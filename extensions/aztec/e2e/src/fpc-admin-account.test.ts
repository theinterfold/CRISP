// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { sha256, hexToBytes, toHex } from 'viem'
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts'
import { adminDigest, parseAdminSignature, signingKeyXY, verifyAdminSignature } from './fpc-admin-account'

const privateKey = generatePrivateKey()
const publicKey = privateKeyToAccount(privateKey).publicKey
const outerHash = hexToBytes(generatePrivateKey()) // any 32 bytes

/** What `sign-admin-hash` makes: raw ECDSA of sha256(outer hash). */
const signDigest = async (hash: Uint8Array, key = privateKey) => {
  const s = await sign({ hash: sha256(hash), privateKey: key, to: 'object' })
  return { r: s.r, s: s.s, hex: `${s.r}${s.s.slice(2)}` as `0x${string}` }
}
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n

test('adminDigest is sha256 of the outer hash', () => {
  assert.equal(adminDigest(outerHash), sha256(outerHash))
})

test('signingKeyXY takes 64 bytes or 65 with the 04 prefix and nothing else', () => {
  assert.equal(signingKeyXY(publicKey).length, 64)
  assert.deepEqual(signingKeyXY(`0x${publicKey.slice(4)}`), signingKeyXY(publicKey))
  assert.throws(() => signingKeyXY('0x1234'), /uncompressed secp256k1/)
})

test('parseAdminSignature: r ‖ s (64 bytes) and r ‖ s ‖ v (65), low-s only', async () => {
  const { r, s, hex } = await signDigest(outerHash)
  const parsed = parseAdminSignature(hex)
  assert.equal(toHex(parsed.r), r)
  assert.equal(toHex(parsed.s), s)
  assert.deepEqual(parseAdminSignature(`${hex}1b`), parsed)
  assert.deepEqual(parseAdminSignature(hex.slice(2)), parsed)
  assert.throws(() => parseAdminSignature('0x1234'), /64 bytes/)
  const high = SECP256K1_N - BigInt(s)
  assert.throws(() => parseAdminSignature(`${r}${high.toString(16).padStart(64, '0')}`), /not low-s/)
})

test('verifyAdminSignature: the signer over sha256(hash) verifies; another key, another hash, the hash itself and a high-s twin do not', async () => {
  const good = parseAdminSignature((await signDigest(outerHash)).hex)
  assert.equal(await verifyAdminSignature(outerHash, publicKey, good), true)

  const other = parseAdminSignature((await signDigest(outerHash, generatePrivateKey())).hex)
  assert.equal(await verifyAdminSignature(outerHash, publicKey, other), false)

  assert.equal(await verifyAdminSignature(hexToBytes(generatePrivateKey()), publicKey, good), false)

  // A signature of the hash itself (no sha256) is not what the account verifies.
  const raw = await sign({ hash: toHex(outerHash), privateKey, to: 'object' })
  const unhashed = { r: Buffer.from(hexToBytes(raw.r)), s: Buffer.from(hexToBytes(raw.s)) }
  assert.equal(await verifyAdminSignature(outerHash, publicKey, unhashed), false)

  // The high-s twin (n - s) is a valid ECDSA signature for most verifiers; the account must not receive one, and neither verifier nor parser lets it through.
  const twin = { r: good.r, s: Buffer.from(hexToBytes(`0x${(SECP256K1_N - BigInt(toHex(good.s))).toString(16).padStart(64, '0')}`)) }
  assert.equal(await verifyAdminSignature(outerHash, publicKey, twin).catch(() => false), false)
})
