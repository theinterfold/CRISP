// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import {
  SIGNER_CHECK_MAX_AGE_DAYS,
  cachedVkHashes,
  completeSignatureText,
  newlyModifiedFiles,
  reviewedValue,
  sameNumber,
  signerCheckEvidence,
  signerCheckMessage,
  utcDate,
  verifySignerCheckEvidence,
} from './driver-checks'

const key = generatePrivateKey()
const account = privateKeyToAccount(key)
const publicKey = `0x${account.publicKey.slice(4)}`
const context = { chainId: 1, rollupVersion: 2070860440, publicKey }
const today = new Date('2026-12-17T12:00:00Z')
const attest = async (ctx = context, date = utcDate(today), signer = account) =>
  signerCheckEvidence(date, await signer.signMessage({ message: signerCheckMessage(ctx, date) }))

test('reviewedValue: the pin decides on mainnet, a repeat is a cross-check, a change is refused', () => {
  assert.equal(reviewedValue(true, 'admin', undefined, '0xAbC'), '0xAbC')
  assert.equal(reviewedValue(true, 'admin', '0xabc', '0xAbC'), '0xAbC')
  assert.throws(() => reviewedValue(true, 'admin', '0xdef', '0xAbC'), /not the reviewed value/)
  assert.equal(reviewedValue(true, 'salt', '0', '0', sameNumber), '0')
  assert.equal(reviewedValue(true, 'salt', '0x0', '0', sameNumber), '0')
  assert.throws(() => reviewedValue(true, 'salt', '1', '0', sameNumber), /not the reviewed value/)
})

test('reviewedValue: an empty pin and any other network leave the flag in charge', () => {
  assert.equal(reviewedValue(true, 'l1-program', undefined, ''), undefined)
  assert.equal(reviewedValue(true, 'l1-program', '0x1', ''), '0x1')
  assert.equal(reviewedValue(false, 'admin', '0xdef', '0xAbC'), '0xdef')
  assert.equal(reviewedValue(false, 'admin', undefined, '0xAbC'), undefined)
})

test('signer-check evidence: the pinned key signing the message of this network passes', async () => {
  assert.deepEqual(await verifySignerCheckEvidence(await attest(), context, today), { date: '2026-12-17' })
  const older = utcDate(new Date(today.getTime() - SIGNER_CHECK_MAX_AGE_DAYS * 86_400_000))
  assert.deepEqual(await verifySignerCheckEvidence(await attest(context, older), context, today), { date: older })
})

test('signer-check evidence: another key, another network, another pin, a stale or future date are refused', async () => {
  const other = privateKeyToAccount(generatePrivateKey())
  await assert.rejects(verifySignerCheckEvidence(await attest(context, utcDate(today), other), context, today), /not signed by the pinned/)
  const sepolia = { ...context, chainId: 11155111 }
  await assert.rejects(verifySignerCheckEvidence(await attest(sepolia), context, today), /not signed by the pinned/)
  await assert.rejects(
    verifySignerCheckEvidence(await attest({ ...context, rollupVersion: 1 }), context, today),
    /not signed by the pinned/,
  )
  const stale = utcDate(new Date(today.getTime() - (SIGNER_CHECK_MAX_AGE_DAYS + 1) * 86_400_000))
  await assert.rejects(verifySignerCheckEvidence(await attest(context, stale), context, today), /dated/)
  const future = utcDate(new Date(today.getTime() + 2 * 86_400_000))
  await assert.rejects(verifySignerCheckEvidence(await attest(context, future), context, today), /dated/)
  // A signature of one day carried over to another date's evidence does not verify.
  const evidence = await attest()
  await assert.rejects(verifySignerCheckEvidence(evidence.replace('2026-12-17', '2026-12-16'), context, today), /not signed by the pinned/)
})

test('signer-check evidence: what is not a signature is refused, and the refusal does not say what would pass', async () => {
  for (const bad of [
    '',
    'signer-check:v1:0x1:abcd',
    'signer-check:v2:2026-12-17:0x1234',
    `signer-check:v2:2026-12-17:0x${'00'.repeat(65)}`,
  ]) {
    const error = await verifySignerCheckEvidence(bad, context, today).then(
      () => undefined,
      (e: Error) => e,
    )
    assert.ok(error, `refused: ${bad}`)
    assert.ok(!error.message.includes(publicKey), 'the refusal must not contain the pinned key')
    assert.ok(!error.message.includes(account.address), 'the refusal must not contain the pinned address')
  }
})

test('completeSignatureText: only a finished 64 or 65 byte hex counts', () => {
  const rs = 'ab'.repeat(64)
  assert.equal(completeSignatureText(rs), rs)
  assert.equal(completeSignatureText(`0x${rs}\n`), `0x${rs}`)
  assert.equal(completeSignatureText(`  ${rs}1b \n`), `${rs}1b`)
  assert.equal(completeSignatureText(''), undefined)
  assert.equal(completeSignatureText('\n'), undefined)
  assert.equal(completeSignatureText(rs.slice(0, 100)), undefined)
  assert.equal(completeSignatureText(`${rs}1`), undefined)
  assert.equal(completeSignatureText(`${rs}1b1b`), undefined)
  assert.equal(completeSignatureText(`${rs.slice(0, 126)}zz`), undefined)
})

test('cachedVkHashes: only the exact key (sources, preset, compilers) reuses a derivation', () => {
  const key = { digest: 'd1', preset: 'secure-8192', bb: 'bb 6.0.0', nargo: 'nargo 1.0.0-rc.3' }
  const hashes = { encryption: `0x${'a'.repeat(64)}`, crisp: `0x${'b'.repeat(64)}` }
  const text = JSON.stringify({ key, hashes, derivedAt: '2026-12-17T00:00:00Z' })
  assert.deepEqual(cachedVkHashes(text, key), { ...hashes, derivedAt: '2026-12-17T00:00:00Z' })
  assert.equal(cachedVkHashes(text, { ...key, digest: 'd2' }), undefined)
  assert.equal(cachedVkHashes(text, { ...key, preset: 'insecure-64' }), undefined)
  assert.equal(cachedVkHashes(text, { ...key, bb: 'bb 6.0.1' }), undefined)
  assert.equal(cachedVkHashes(text, { ...key, nargo: 'nargo 2' }), undefined)
  assert.equal(cachedVkHashes(undefined, key), undefined)
  assert.equal(cachedVkHashes('not json', key), undefined)
  assert.equal(cachedVkHashes(JSON.stringify({ key, hashes: { encryption: '0x1', crisp: hashes.crisp } }), key), undefined)
  // Unknown compilers never match: there is nothing to say the same tools made it.
  const unknown = { ...key, bb: 'unavailable' }
  assert.equal(cachedVkHashes(JSON.stringify({ key: unknown, hashes }), unknown), undefined)
})

test('newlyModifiedFiles: what the derivation changed, not what was already dirty or untracked', () => {
  const before = ' M extensions/aztec/e2e/src/a.ts\n?? scratch.txt\n'
  const after =
    ' M extensions/aztec/e2e/src/a.ts\n M circuits/lib/src/preset.nr\n M packages/crisp-contracts/contracts/verifiers/CRISPVerifier.sol\n?? other.txt\n D gone.nr\n'
  assert.deepEqual(newlyModifiedFiles(before, after), [
    'circuits/lib/src/preset.nr',
    'packages/crisp-contracts/contracts/verifiers/CRISPVerifier.sol',
    'gone.nr',
  ])
  assert.deepEqual(newlyModifiedFiles(after, after), [])
})
