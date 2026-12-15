// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { Address, Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts'

import type { TypedDataSigner } from './ballot'
import type { DigestSigner } from './staging-pass'

/** A key made for one round: the slot to register, and the signers `buildCast` takes. */
export type RoundKey = {
  /** Keep it where the voter keeps the round's other secrets (and back it up): losing it forfeits the registration. */
  privateKey: Hex
  /** The address to register as the voter's slot in this round. */
  slot: Address
  /** `buildCast`'s `staging.signer` of a ZKPassport round: signs the raw staging request digest. */
  digestSigner: DigestSigner
  /** `buildCast`'s `ballot.sign` and `CrispAztecVotes.stagingKey`'s `signer`: signs EIP-712 typed data. */
  typedDataSigner: TypedDataSigner
}

/**
 * A fresh key for ONE round: register its address as the slot, sign the ballot and the staging passes with it, and nothing else, ever.
 *
 * A staging pass reveals a one-time tag of the slot's public key and counter, and anyone who has seen any signature of the key over a
 * known message recovers that public key, enumerates the key's tags (`staging_max_requests` per round) and so links every pass the key
 * made or will make. A wallet key, or a key used in two rounds, has signed such messages: its passes are linkable to it. Never pass a
 * wallet's signer as `staging.signer`; make a key per round with this and keep it apart from every other use.
 */
export const generateRoundKey = (): RoundKey => {
  const privateKey = generatePrivateKey()
  const account = privateKeyToAccount(privateKey)

  return {
    privateKey,
    slot: account.address,
    digestSigner: (digest) => sign({ hash: digest, privateKey, to: 'hex' }),
    typedDataSigner: (typedData) => account.signTypedData(typedData as never),
  }
}
