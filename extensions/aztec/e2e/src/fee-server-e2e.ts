// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Throwaway driver: the CRISP server's fee ticket routes against the Aztec TESTNET, with the server running locally
// (see server/Readme.md "Fee tickets"). Environment:
//   FEE_SERVER_URL   the local server (default http://127.0.0.1:4010)
//   FEE_E3_ID        a live round of the server's program that takes inputs, decimal
//   FEE_TAG          a staging pass tag the server holds as accepted for that round (0x + 32 bytes)
//   FEE_FPC          the CrispFpc (default: the one of the ops state file)
//   AZTEC_NODE_URL   the testnet node (default https://aztec-testnet.drpc.org)
// It prints no key. Steps:
//   cast:     a fresh throwaway account asks for a ticket by the tag, sends a transaction paid by the FPC (SDK payment method),
//             then asks until the server refuses the tag.
//   register: refusals of the register path that a testnet can show (no real passport proof exists to try the positive path).

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { BatchCall } from '@aztec-labs/aztec.js/contracts'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils'
import { poseidon2Hash, poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { formatUnits, sha256, stringToBytes, type Hex } from 'viem'

import { getFeeTicketConfig, requestFeeTicket, FeeTicketError } from '../../sdk/src/fpc-ticket'
import { connectAztec } from '../../sdk/src/session'
import { E2E_DIR } from './config'

const SERVER = process.env.FEE_SERVER_URL ?? 'http://127.0.0.1:4010'
const NODE_URL = process.env.AZTEC_NODE_URL ?? 'https://aztec-testnet.drpc.org'
const E3_ID = process.env.FEE_E3_ID ?? ''
const TAG = (process.env.FEE_TAG ?? '') as Hex
const PROGRAM = (process.env.FEE_PROGRAM ?? '0xa2b8c15f4cc09ad61bd10f5c4573a1327a3d2986').toLowerCase()
const DOMAIN = process.env.FEE_ZKPASSPORT_DOMAIN ?? 'poll.theinterfold.com'
const CAPSULE = process.env.FEE_FIXTURE_CAPSULE ?? join(E2E_DIR, '..', '..', '..', 'server', 'tests', 'fixtures', 'zkpassport_age_capsule.hex')
const fj = (value: bigint) => `${formatUnits(value, 18)} FJ`
const hex32 = (value: bigint) => `0x${value.toString(16).padStart(64, '0')}`

const post = async (body: unknown) => {
  const response = await fetch(`${SERVER}/voting/remote-input/fee-ticket`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
  const text = await response.text()
  let message = text
  try {
    const json = JSON.parse(text)
    message = json.error ?? `ticket for ${json.expiresAt}, limits ${json.maxL2Gas} L2 / ${json.maxDaGas} DA`
  } catch {
    // keep the text
  }
  return { status: response.status, message }
}

const scopeHash = (value: string) => BigInt(sha256(stringToBytes(value))) >> 8n

/** ZKPassport's bind commitment of (account, chain id) as `commitments.nr` builds it; the server recomputes the same. */
const bindCommitment = async (account: bigint, chainId: number): Promise<bigint> => {
  const chain = Buffer.alloc(4)
  chain.writeUInt32BE(chainId)
  let unused = 0
  while (unused < 3 && chain[unused] === 0) unused++
  const bytes = chain.subarray(unused)
  const data = Buffer.alloc(509)
  data[0] = 1
  data[2] = 32
  Buffer.from(account.toString(16).padStart(64, '0'), 'hex').copy(data, 3)
  data[35] = 2
  data[37] = bytes.length
  bytes.copy(data, 38)
  const fields = 17
  const first = 31 - (fields * 31 - 509)
  const packed = new Array<bigint>(fields).fill(0n)
  packed[fields - 1] = BigInt(`0x${data.subarray(0, first).toString('hex')}`)
  for (let index = 0; index < fields - 1; index++) packed[fields - 2 - index] = BigInt(`0x${data.subarray(first + index * 31, first + (index + 1) * 31).toString('hex')}`)
  return (await poseidon2Hash([new Fr(8n), new Fr(BigInt(fields)), ...packed.map((field) => new Fr(field))])).toBigInt()
}

const ageCommitment = async (minAge: number) => (await poseidon2Hash([new Fr(1n), new Fr(2n), new Fr(BigInt(minAge)), new Fr(0n)])).toBigInt()

const main = async () => {
  if (!E3_ID || !TAG) throw new Error('set FEE_E3_ID and FEE_TAG')
  const node = createAztecNodeClient(NODE_URL)
  const info = await node.getNodeInfo()
  if (info.l1ChainId === 1) throw new Error('testnet only')
  const config = await getFeeTicketConfig(SERVER)
  console.log(`server config: fpc ${config.fpc} L1 chain ${config.chainId} rollup ${config.rollupVersion} (node: ${info.l1ChainId} / ${info.rollupVersion})`)
  if (config.chainId !== info.l1ChainId || config.rollupVersion !== info.rollupVersion) throw new Error('the server issues for another network')
  const fpc = AztecAddress.fromStringUnsafe(config.fpc)
  const balance = () => getFeeJuiceBalance(fpc, node)

  // ---- cast
  console.log('\n== cast: a ticket by a staging pass tag, a fresh throwaway account, a transaction paid by the FPC')
  const requested: string[] = []
  const session = await connectAztec(NODE_URL, {
    fpc: {
      address: fpc,
      getTicket: async (account) => {
        requested.push(account.toString())
        return requestFeeTicket(SERVER, { kind: 'cast', e3Id: E3_ID, tag: TAG, account })
      },
    },
  })
  try {
    console.log(`fresh account ${session.address.toString()}`)
    const before = await balance()
    const { receipt } = await new BatchCall(session.wallet, []).send({ from: session.address, fee: await session.nextFee() })
    session.ticketSpent?.()
    const after = await balance()
    console.log(`tx ${receipt.txHash} block ${receipt.blockNumber} status ${receipt.status} fee ${fj(receipt.transactionFee ?? 0n)}`)
    console.log(`FPC balance ${fj(before)} -> ${fj(after)} (-${fj(before - after)}); tickets requested for the tx: ${requested.length}, all for this account: ${requested.every((a) => a === session.address.toString())}`)
    if (!(before > after)) throw new Error('the FPC was not debited')
  } finally {
    await session.stop()
  }
  const account = hex32(0xabcdef5678n)
  console.log('asking again with the same tag while its ticket is still valid (must be refused):')
  const again = await post({ kind: 'cast', e3Id: E3_ID, tag: TAG, account })
  console.log(`  ${again.status} ${again.message}`)
  if (process.env.FEE_WAIT_REISSUE) {
    // The ticket expires on a 10-minute boundary at most TTL away; after it, one more is allowed (FEE_REISSUES_PER_PASS), then no more.
    const wait = Number(process.env.FEE_WAIT_REISSUE)
    console.log(`waiting ${wait}s for the ticket to expire, then asking until the server refuses the tag`)
    await new Promise((resolve) => setTimeout(resolve, wait * 1000))
    for (let attempt = 1; attempt <= 3; attempt++) {
      const answer = await post({ kind: 'cast', e3Id: E3_ID, tag: TAG, account })
      console.log(`  after expiry, request ${attempt}: ${answer.status} ${answer.message}`)
      if (answer.status !== 200) break
    }
  }
  const unknown = await post({ kind: 'cast', e3Id: E3_ID, tag: `0x${'11'.repeat(32)}`, account })
  console.log(`  a tag the server never accepted: ${unknown.status} ${unknown.message}`)

  if (process.env.FEE_SKIP_REGISTER) return console.log('\nok (register skipped)')

  // ---- register: refusals
  console.log('\n== register: what the server refuses')
  const fresh = 0x1234abcdn * 10n ** 40n + 7n
  const rubbish = await post({ kind: 'register', e3Id: E3_ID, account: hex32(fresh), proof: '0x1234' })
  console.log(`  not a capsule: ${rubbish.status} ${rubbish.message}`)

  const fields = readFileSync(CAPSULE, 'utf8').trim().replace(/^0x/, '').match(/.{64}/g)!.map((word) => BigInt(`0x${word}`))
  if (fields.length !== 585) throw new Error('unexpected fixture capsule')
  const toHex = (list: bigint[]) => `0x${list.map((field) => field.toString(16).padStart(64, '0')).join('')}`
  const scopeText = `crisp-aztec:${info.l1ChainId}:${PROGRAM}:${E3_ID}`
  const now = BigInt(Math.floor(Date.now() / 1000))
  // The registry's current roots, which the server reads the same way: the newest certificate and circuit roots.
  const roots = await liveRoots(info.l1ChainId)
  const forge = async (account: bigint, edit: (inputs: bigint[]) => void) => {
    const capsule = [...fields]
    const inputs = capsule.slice(573, 584) // outer_count_5: 11 public inputs
    inputs[0] = roots.certificate
    inputs[1] = roots.circuit
    inputs[2] = now
    inputs[3] = scopeHash(DOMAIN)
    inputs[4] = scopeHash(scopeText)
    inputs[5] = await bindCommitment(account, info.rollupVersion)
    inputs[6] = await ageCommitment(18)
    edit(inputs)
    capsule.splice(573, 11, ...inputs)
    return toHex(capsule)
  }
  const attempt = async (what: string, account: bigint, edit: (inputs: bigint[]) => void) => {
    let answer = await post({ kind: 'register', e3Id: E3_ID, account: hex32(account), proof: await forge(account, edit) })
    if (answer.status === 429 && answer.message.includes('slow down')) {
      // The per-caller window (30 a minute, a registration counts 3): wait for it and ask again.
      await new Promise((resolve) => setTimeout(resolve, 61_000))
      answer = await post({ kind: 'register', e3Id: E3_ID, account: hex32(account), proof: await forge(account, edit) })
    }
    console.log(`  ${what}: ${answer.status} ${answer.message}`)
    return answer
  }
  // The fixture's key is a real ZKPassport outer key; its proof is not for these inputs, so it must be refused where bb verifies,
  // and only there if everything before it holds (domain, scope, bind, age, freshness, registry key and roots).
  await attempt('forged capsule, real registry roots, real key (refused by the proof check only)', fresh, () => {})
  await attempt('forged capsule bound to another account', fresh, (inputs) => void (inputs[5] = inputs[5]! + 1n))
  await attempt('forged capsule for another round scope', fresh, (inputs) => void (inputs[4] = scopeHash(`${scopeText}0`)))
  await attempt('forged capsule for another service domain', fresh, (inputs) => void (inputs[3] = scopeHash('example.com')))
  await attempt('forged capsule with a made-up certificate tree', fresh, (inputs) => void (inputs[0] = inputs[0]! + 1n))
  await attempt('forged capsule with a made-up circuit tree', fresh, (inputs) => void (inputs[1] = inputs[1]! + 1n))
  await attempt('forged capsule of a mock document', fresh, (inputs) => void (inputs[7] = 2n))
  await attempt('forged capsule of a salted identifier', fresh, (inputs) => void (inputs[7] = 1n))
  await attempt('forged capsule with a proof dated a month ago', fresh, (inputs) => void (inputs[2] = now - 30n * 86400n))
  console.log('\nok')
}

/** The newest certificate and circuit registry roots of ZKPassport's registry on this network (`latest`, read from public storage). */
const liveRoots = async (l1ChainId: number) => {
  if (l1ChainId !== 11155111) throw new Error('the registry address below is the Aztec testnet one')
  const registry = '0x019de2b2c83e178733dce20707949a17ec3465caba6ccd24b3d861f151bf0f30'
  const slot = async (map: bigint, key: bigint) => (await poseidon2HashWithSeparator([new Fr(map), new Fr(key)], 4015149901)).toBigInt()
  const read = async (at: bigint) => {
    const response = await fetch(NODE_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'node_getPublicStorageAt', params: ['latest', registry, hex32(at)] }),
    })
    return BigInt((await response.json()).result)
  }
  // `latest[id]` is a DelayedPublicMutable of two fields at 5 slots: [timestamps, pre.latest, pre.previous, post.latest, post.previous].
  const latest = async (id: bigint) => {
    const first = await slot(8n, id)
    const [timestamps, preLatest, , postLatest] = await Promise.all([0n, 1n, 2n, 3n].map((offset) => read(first + offset)))
    return (BigInt.asUintN(64, (timestamps ?? 0n) & 0xffffffffn) <= BigInt(Math.floor(Date.now() / 1000)) ? postLatest : preLatest)!
  }
  return { certificate: await latest(1n), circuit: await latest(2n) }
}

main().catch((error) => {
  console.error(error instanceof FeeTicketError ? `${error.message}` : error)
  process.exit(1)
})
