// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The `CrispFpc` admin: an Aztec ECDSA-K account (`@aztec-labs/accounts` EcdsaKAccount, class published like any contract) whose secp256k1 signing key is held outside
// (a hardware or multisig signer). Deploying it needs the account's secret key and salt (they fix the address) and the signer's PUBLIC key, never the signing key: a
// deployer account pays and sends the transaction, and the account's own auth witness provider is never asked for a signature. That provider refuses to sign.

import { readFileSync } from 'node:fs'
import { DefaultAccountContract } from '@aztec-labs/accounts/defaults'
import { EcdsaKAccountContractArtifact } from '@aztec-labs/accounts/ecdsa'
import type { AuthWitnessProvider } from '@aztec-labs/aztec.js/account'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import type { ContractArtifact } from '@aztec-labs/stdlib/abi'
import { bytesToHex, hexToBytes, type Hex } from 'viem'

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

/** The EcdsaK account contract for a signer whose key lives elsewhere: constructor arguments from the public key, and no signing. */
export class ExternalEcdsaKAccountContract extends DefaultAccountContract {
  constructor(private readonly signingPublicKey: Hex) {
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
      createAuthWit: () => {
        throw new Error('The admin signing key is held outside: this account signs nothing here')
      },
    }
  }
}
