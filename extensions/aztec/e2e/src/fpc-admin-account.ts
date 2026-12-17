// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The `CrispFpc` admin: an Aztec ECDSA-K account (`@aztec-labs/accounts` EcdsaKAccount, class published like any contract) whose secp256k1 signing key is held outside
// (a raw secp256k1 key on another machine: the account needs a plain signature of a sha256 digest, so a multisig, or a wallet that signs only messages or typed data, cannot
// be the signer; `sign-admin-hash` signs from a key in a variable or a file). Deploying it needs the account's secret key and salt (they fix the address) and the signer's PUBLIC key, never the signing key: a
// deployer account pays and sends the transaction, and the account's own auth witness provider is never asked for a signature.
//
// A transaction the admin sends (`set_policy`, `propose_admin`, `accept_admin`) is signed outside: the provider shows the digest to sign, takes the signature from the
// signer (`sign-admin-hash`, or any signer that makes a raw secp256k1 ECDSA signature of a 32-byte digest), and checks it against the signer's public key before it
// lets the transaction go on. The account contract verifies `r ‖ s` over `sha256(outer hash)` as a raw digest (no Ethereum message prefix).

import { readFileSync } from 'node:fs'
import { DefaultAccountContract } from '@aztec-labs/accounts/defaults'
import { EcdsaKAccountContractArtifact } from '@aztec-labs/accounts/ecdsa'
import type { AuthWitnessProvider } from '@aztec-labs/aztec.js/account'
import { Ecdsa, EcdsaSignature } from '@aztec-labs/foundation/crypto/ecdsa'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import type { ContractArtifact } from '@aztec-labs/stdlib/abi'
import { AuthWitness } from '@aztec-labs/stdlib/auth-witness'
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded'
import { bytesToHex, hexToBytes, sha256, type Hex } from 'viem'

/** What `AZTEC_ACCOUNT_*` of the admin's env file holds. The secret and the salt are not signing keys, but they are the account's: keep the file private. */
export type AdminAccountFile = { secret: Fr; salt: Fr; signingPublicKey: Hex; type: string }

/** The signer's public key as 64 bytes `x ‖ y`, from 64 bytes or the 65-byte `04`-prefixed form. */
export const signingKeyXY = (publicKey: string): Uint8Array => {
  const bytes = hexToBytes(publicKey as Hex)
  const key = bytes.length === 65 && bytes[0] === 4 ? bytes.slice(1) : bytes
  if (key.length !== 64)
    throw new Error('The admin signing public key is an uncompressed secp256k1 key: 64 bytes (x ‖ y), or 65 with the 04 prefix')
  return key
}

export const readAdminAccountFile = (path: string): AdminAccountFile => {
  const values = Object.fromEntries(
    readFileSync(path, 'utf8')
      .split('\n')
      .filter((line) => /^[A-Z_]+=/.test(line))
      .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1).trim()]),
  )
  for (const name of ['AZTEC_ACCOUNT_SECRET', 'AZTEC_ACCOUNT_SALT', 'AZTEC_ACCOUNT_SIGNING_PUBKEY', 'AZTEC_ACCOUNT_TYPE'])
    if (!values[name]) throw new Error(`${path} has no ${name}`)
  return {
    secret: Fr.fromHexString(values.AZTEC_ACCOUNT_SECRET!),
    salt: Fr.fromHexString(values.AZTEC_ACCOUNT_SALT!),
    signingPublicKey: bytesToHex(signingKeyXY(values.AZTEC_ACCOUNT_SIGNING_PUBKEY!)),
    type: values.AZTEC_ACCOUNT_TYPE!,
  }
}

// -----------------------------------------------------------------------------------------------------------------------------
// The signature the account contract accepts
// -----------------------------------------------------------------------------------------------------------------------------

/** The secp256k1 group order's half: the account takes low-s signatures only (`sign-admin-hash` makes them; another signer may not). */
const HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n

/** What the external signer signs: `sha256` of the 32-byte outer hash, as a raw digest. */
export const adminDigest = (outerHash: Uint8Array): Hex => sha256(outerHash)

/** `r ‖ s` (64 bytes), or `r ‖ s ‖ v` (65 bytes: `v` is dropped), as hex; low-s is required. */
export const parseAdminSignature = (value: string): { r: Buffer; s: Buffer } => {
  const trimmed = value.trim()
  const bytes = hexToBytes((trimmed.startsWith('0x') ? trimmed : `0x${trimmed}`) as Hex)
  if (bytes.length !== 64 && bytes.length !== 65)
    throw new Error(`A signature is r ‖ s (64 bytes) or r ‖ s ‖ v (65 bytes), got ${bytes.length} bytes`)
  const r = Buffer.from(bytes.slice(0, 32))
  const s = Buffer.from(bytes.slice(32, 64))
  if (BigInt(bytesToHex(s)) > HALF_ORDER)
    throw new Error('The signature is not low-s: the account contract would refuse it (sign-admin-hash makes low-s signatures)')
  return { r, s }
}

/** Whether `signature` is the signer's over `sha256(outerHash)`; the verifier is bb's (the primitive the account contract uses). `v` plays no part in verifying. */
export const verifyAdminSignature = (outerHash: Uint8Array, signingPublicKey: Hex, signature: { r: Buffer; s: Buffer }): Promise<boolean> =>
  new Ecdsa().verifySignature(
    Buffer.from(outerHash),
    Buffer.from(signingKeyXY(signingPublicKey)),
    new EcdsaSignature(signature.r, signature.s, Buffer.from([27])),
  )

/** Shows the digest to the signer and returns what it signed. */
export type ExternalSign = (request: { outerHash: Hex; digest: Hex }) => Promise<string>

/** The EcdsaK account contract for a signer whose key lives elsewhere: constructor arguments from the public key, and signatures from `sign` (none: it refuses). */
export class ExternalEcdsaKAccountContract extends DefaultAccountContract {
  constructor(
    private readonly signingPublicKey: Hex,
    private readonly sign?: ExternalSign,
  ) {
    super()
  }

  getContractArtifact(): Promise<ContractArtifact> {
    return Promise.resolve(EcdsaKAccountContractArtifact)
  }

  getInitializationFunctionAndArgs() {
    const key = signingKeyXY(this.signingPublicKey)
    return Promise.resolve({ constructorName: 'constructor', constructorArgs: [[...key.subarray(0, 32)], [...key.subarray(32, 64)]] })
  }

  getAuthWitnessProvider(): AuthWitnessProvider {
    return {
      createAuthWit: async (messageHash: Fr | Buffer) => {
        if (!this.sign) throw new Error('The admin signing key is held outside: this account signs nothing here')
        const hash = messageHash instanceof Fr ? messageHash : Fr.fromBuffer(messageHash)
        const outerHash = bytesToHex(hash.toBuffer())
        const signature = parseAdminSignature(await this.sign({ outerHash, digest: adminDigest(hash.toBuffer()) }))
        if (!(await verifyAdminSignature(hash.toBuffer(), this.signingPublicKey, signature)))
          throw new Error("That is not the admin signer's signature of the digest above: nothing was sent")
        return new AuthWitness(hash, [...signature.r, ...signature.s])
      },
    }
  }
}

type AccountContractsProvider = ConstructorParameters<typeof EmbeddedWallet>[3]

/** The wallet's account contracts, except that an ECDSA-K account is this one: `signingKey` is the signer's PUBLIC key there. */
class ExternalAccountContracts implements AccountContractsProvider {
  sign?: ExternalSign

  constructor(private readonly inner: AccountContractsProvider) {}

  getSchnorrAccountContract = (...a: Parameters<AccountContractsProvider['getSchnorrAccountContract']>) =>
    this.inner.getSchnorrAccountContract(...a)
  getSchnorrInitializerlessAccountContract = (...a: Parameters<AccountContractsProvider['getSchnorrInitializerlessAccountContract']>) =>
    this.inner.getSchnorrInitializerlessAccountContract(...a)
  getEcdsaRAccountContract = (...a: Parameters<AccountContractsProvider['getEcdsaRAccountContract']>) =>
    this.inner.getEcdsaRAccountContract(...a)
  getStubAccountContractArtifact = (...a: Parameters<AccountContractsProvider['getStubAccountContractArtifact']>) =>
    this.inner.getStubAccountContractArtifact(...a)
  createStubAccount = (...a: Parameters<AccountContractsProvider['createStubAccount']>) => this.inner.createStubAccount(...a)
  getEcdsaKAccountContract = (signingPublicKey: Buffer) =>
    Promise.resolve(
      new ExternalEcdsaKAccountContract(bytesToHex(signingPublicKey), this.sign ? (request) => this.sign!(request) : undefined),
    )
}

/** An embedded wallet whose ECDSA-K accounts sign through `external.sign` (see `ExternalAccountContracts`): register the admin with `createECDSAKAccount(secret, salt, <public key>)`. */
export class AdminWallet extends EmbeddedWallet {
  readonly external: ExternalAccountContracts

  constructor(...args: ConstructorParameters<typeof EmbeddedWallet>) {
    const external = new ExternalAccountContracts(args[3])
    super(args[0], args[1], args[2], external, args[4])
    this.external = external
  }
}
