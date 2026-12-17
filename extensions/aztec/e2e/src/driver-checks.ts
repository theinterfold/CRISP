// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The pure decisions of `deploy-mainnet.ts` that a mistake would turn into a wrong mainnet deployment: what a reviewed pin allows, what counts as evidence that the
// availability signer was checked against the real server key, and when a signature file is complete. No flags, no network: they are tested in `driver-checks.test.ts`.

import { type Hex, hashMessage, recoverPublicKey } from 'viem'

/** The value of `name` on the mainnet: the reviewed `pin`. A `given` flag or variable may repeat it (a cross-check) but not change it. `pin === ''` is not pinned yet: `given` decides. */
export const reviewedValue = (
  mainnetChain: boolean,
  name: string,
  given: string | undefined,
  pin: string,
  same: (a: string, b: string) => boolean = (a, b) => a.toLowerCase() === b.toLowerCase(),
): string | undefined => {
  if (!mainnetChain || pin === '') return given
  if (given !== undefined && !same(given, pin))
    throw new Error(
      `--${name} (${given}) is not the reviewed value in mainnet-inputs.json (${pin}); change the file in a reviewed commit instead`,
    )
  return pin
}

export const sameNumber = (a: string, b: string) => BigInt(a) === BigInt(b)

// -------------------------------------------------------------------------------------------------------------------------------
// Evidence that the pinned availability signer is the server's key
// -------------------------------------------------------------------------------------------------------------------------------

export const SIGNER_CHECK_PURPOSE = 'crisp-aztec mainnet deploy: the signer of the CrispAztec constructor'
/** How many days an attestation stays good: the check is made close to the send. */
export const SIGNER_CHECK_MAX_AGE_DAYS = 7

export type SignerCheckContext = { chainId: number; rollupVersion: number; publicKey: string }

/** What the server key signs: it names the network, the rollup, the pinned public key, the purpose and the day, so a signature made for anything else does not verify. */
export const signerCheckMessage = ({ chainId, rollupVersion, publicKey }: SignerCheckContext, date: string): string =>
  [
    'CRISP Signal availability signer check',
    `purpose: ${SIGNER_CHECK_PURPOSE}`,
    `L1 chain id: ${chainId}`,
    `Aztec rollup version: ${rollupVersion}`,
    `availability signer public key: ${publicKey.toLowerCase()}`,
    `date: ${date}`,
  ].join('\n')

const DAY = 86_400_000
export const utcDate = (at: Date) => at.toISOString().slice(0, 10)

export const signerCheckEvidence = (date: string, signature: Hex) => `signer-check:v2:${date}:${signature}`

/**
 * The attestation `check-signer` made, checked: the signature recovers exactly the pinned public key from the message of `context` and the date it names, and
 * the date is today or at most a week old. Throws without naming what it expected: a refusal must not hand over what would pass.
 */
export const verifySignerCheckEvidence = async (
  evidence: string,
  context: SignerCheckContext,
  now: Date = new Date(),
): Promise<{ date: string }> => {
  const match = /^signer-check:v2:(\d{4}-\d{2}-\d{2}):(0x[0-9a-fA-F]{130})$/.exec(evidence.trim())
  if (!match) throw new Error('The signer-check evidence is not in the form `check-signer` prints (signer-check:v2:<date>:<signature>)')
  const [, date, signature] = match as unknown as [string, string, Hex]
  const age = (Date.parse(`${utcDate(now)}T00:00:00Z`) - Date.parse(`${date}T00:00:00Z`)) / DAY
  if (!(age >= 0 && age <= SIGNER_CHECK_MAX_AGE_DAYS))
    throw new Error(
      `The signer-check evidence is dated ${date}: it must be from the last ${SIGNER_CHECK_MAX_AGE_DAYS} days and not from the future; run \`check-signer\` again`,
    )
  let recovered: Hex
  try {
    recovered = await recoverPublicKey({ hash: hashMessage(signerCheckMessage(context, date)), signature })
  } catch {
    throw new Error('The signer-check evidence has no valid signature')
  }
  if (recovered.slice(4).toLowerCase() !== context.publicKey.slice(2).toLowerCase())
    throw new Error('The signer-check evidence is not signed by the pinned availability signer for this network and purpose')
  return { date }
}

// -------------------------------------------------------------------------------------------------------------------------------
// The signature file of `admin-call`
// -------------------------------------------------------------------------------------------------------------------------------

/**
 * The content of the signature file once it is complete: 64 or 65 bytes of hex (with or without `0x`), surrounded by whitespace at most. A file that is empty or half
 * written (`sign-admin-hash … > file` creates it before it prints) is not complete yet, so the caller keeps waiting.
 */
export const completeSignatureText = (text: string): string | undefined =>
  /^(0x)?[0-9a-fA-F]{128}([0-9a-fA-F]{2})?$/.test(text.trim()) ? text.trim() : undefined

// -------------------------------------------------------------------------------------------------------------------------------
// The verification-key hash derivation (it compiles the circuits: minutes, and it rewrites tracked files)
// -------------------------------------------------------------------------------------------------------------------------------

export type VkHashes = { encryption: string; crisp: string }
/** What the hashes depend on: the circuit sources (digest of `scripts/circuit-sources.mjs`, which includes the pinned Interfold release), the preset and the compilers. */
export type VkCacheKey = { digest: string; preset: string; bb: string; nargo: string }

const hash32 = /^0x[0-9a-f]{64}$/

/** The hashes a cache file holds for exactly this key, or undefined (no file, another key, a broken file): the caller then derives them. */
export const cachedVkHashes = (text: string | undefined, key: VkCacheKey): (VkHashes & { derivedAt: string }) | undefined => {
  if (!text) return undefined
  try {
    const cache = JSON.parse(text) as { key?: VkCacheKey; hashes?: VkHashes; derivedAt?: string }
    const same =
      cache.key &&
      cache.key.digest === key.digest &&
      cache.key.preset === key.preset &&
      cache.key.bb === key.bb &&
      cache.key.nargo === key.nargo &&
      key.bb !== 'unavailable' &&
      key.nargo !== 'unavailable'
    if (!same || !cache.hashes || !hash32.test(cache.hashes.encryption) || !hash32.test(cache.hashes.crisp)) return undefined
    return { ...cache.hashes, derivedAt: String(cache.derivedAt) }
  } catch {
    return undefined
  }
}

/** The files `git status --porcelain` lists as modified or deleted now but did not before: what the derivation changed and must put back. */
export const newlyModifiedFiles = (before: string, after: string): string[] => {
  const paths = (porcelain: string) =>
    porcelain
      .split('\n')
      .filter((line) => line.length > 3 && !line.startsWith('??'))
      .map((line) => line.slice(3))
  const was = new Set(paths(before))
  return paths(after).filter((path) => !was.has(path))
}
