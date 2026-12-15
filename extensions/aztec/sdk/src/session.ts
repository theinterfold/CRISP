// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts'
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils'
import { type FeePaymentMethod, SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { SPONSORED_FPC_SALT } from '@aztec-labs/constants'
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254'
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC'
import { Gas } from '@aztec-labs/stdlib/gas'
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client'
import { EmbeddedWallet, type EmbeddedWalletOptions } from '@aztec-labs/wallets/embedded'

import { CrispFpcFeePaymentMethod, FPC_DEFAULT_GAS_LIMITS } from './fpc'
import type { FeeTicket } from './fpc-ticket'

/**
 * A connection to an Aztec network: a node, a wallet holding one account, and the sponsor that pays its fees.
 *
 * The account is an initializerless Schnorr account. It needs no deployment transaction. By default its keys are random:
 * nothing links two sessions and nothing is stored once the process exits, so a voter's account is disposable and a
 * keeper's holds no funds. The fee is paid by the network's canonical SponsoredFPC, which sponsors every transaction, or by a
 * `CrispFpc` when `ConnectOptions.fpc` names one (mainnet has no SponsoredFPC).
 */
export type AztecSession = {
  node: AztecNode
  wallet: EmbeddedWallet
  /** The account every transaction is sent from. A ZKPassport proof is bound to this address. */
  address: AztecAddress
  /**
   * How every transaction pays. With a `CrispFpc` the gas limits are fixed (`ConnectOptions.fpc.gasLimits`, default
   * `FPC_DEFAULT_GAS_LIMITS`) and teardown limits are zero: the wallet would otherwise simulate with estimation limits far above the
   * FPC's policy, and the FPC refuses those.
   */
  fee: {
    paymentMethod?: FeePaymentMethod
    gasSettings?: { gasLimits: Gas; teardownGasLimits: Gas }
  }
  /** Called after every send: it spends the account's `CrispFpc` ticket, so the next transaction needs a new one. Set only with `ConnectOptions.fpc`. */
  ticketSpent?: () => void
  /** The rollup version L1 messages are addressed to. */
  rollupVersion: number
  /** The L1 chain the rollup settles on. */
  l1ChainId: number
  stop: () => Promise<void>
}

/** The canonical SponsoredFPC instance: deployed by the local network and by public networks with a zero salt. */
const sponsoredFpc = () => getContractInstanceFromInstantiationParams(SponsoredFPCContract.artifact, { salt: new Fr(SPONSORED_FPC_SALT) })

export type ConnectOptions = {
  /**
   * Prove transactions client-side (default). The embedded wallet does not prove unless told to, and a transaction it did
   * not prove is not checked at all by its own simulation: the ACVM does not run the `verify_honk_proof` recursion that the
   * ZKPassport and ballot checks rest on. A public network rejects such a transaction; a local network accepts it, so turning
   * this off there trades the check for speed.
   */
  prove?: boolean
  /** The account's keys. Default: random ones. Pass stored keys to keep one Aztec address across sessions. */
  account?: { secret: Fr; salt: Fr; signingKey: Fq }
  /** The PXE's store. Default: the wallet's own. A browser passes an in-memory store, so that every tab can hold a session. */
  pxeStore?: NonNullable<EmbeddedWalletOptions['pxe']>['store']
  /**
   * Pay every fee from the account's own Fee Juice balance, with no fee payer: for a keeper on a network without a SponsoredFPC. The
   * account must be funded (`account` keys that stay the same between runs, Fee Juice bridged to its address and claimed).
   * Mutually exclusive with `fpc`.
   */
  feeFromAccount?: boolean
  /**
   * Pay fees through this `CrispFpc` instead of the SponsoredFPC: its address and where the account's tickets come from (the CRISP
   * server's issuer: `requestFeeTicket`; an app never signs tickets). The FPC must be deployed; the wallet learns its instance from the node.
   */
  fpc?: {
    address: AztecAddress
    getTicket: (account: AztecAddress) => Promise<FeeTicket>
    /**
     * The gas limits of every transaction: at most the policy's `max_l2_gas` and `max_da_gas`, at least what the dearest call uses
     * (a `cast` or a registration at the last census leaf). Gas is charged as used, not as limited, but the fee payer must
     * cover limit × fee bid, so keep them close to the worst real transaction. Default: `FPC_DEFAULT_GAS_LIMITS`, the
     * caps of the policy `pnpm fpc deploy` schedules.
     */
    gasLimits?: { l2Gas: number; daGas: number }
  }
}

export const connectAztec = async (nodeUrl: string, options: ConnectOptions = {}): Promise<AztecSession> => {
  const node = createAztecNodeClient(nodeUrl)
  const wallet = await EmbeddedWallet.create(node, {
    ephemeral: true,
    pxe: { proverEnabled: options.prove ?? true, ...(options.pxeStore && { store: options.pxeStore }) },
  })
  try {
    const { secret, salt, signingKey } = options.account ?? { secret: Fr.random(), salt: Fr.random(), signingKey: Fq.random() }
    const account = await wallet.createSchnorrInitializerlessAccount(secret, salt, signingKey)
    if (options.fpc && options.feeFromAccount) throw new Error('Pay fees through a CrispFpc or from the account, not both')
    let paymentMethod: FeePaymentMethod | undefined
    let gasSettings: AztecSession['fee']['gasSettings']
    let ticketSpent: (() => void) | undefined
    if (options.feeFromAccount) {
      paymentMethod = undefined
    } else if (options.fpc) {
      const instance = await node.getContract(options.fpc.address)
      if (!instance) throw new Error(`No contract is deployed at the fee payer ${options.fpc.address.toString()}`)
      // Dynamic so that the artifact (1.7 MB) is a chunk only a session with a CrispFpc fetches.
      const { CrispFpcContractArtifact } = await import('./bindings/CrispFpc')
      await wallet.registerContract(instance, CrispFpcContractArtifact)
      const fpcPayment = new CrispFpcFeePaymentMethod(options.fpc.address, account.address, options.fpc.getTicket)
      paymentMethod = fpcPayment
      ticketSpent = () => fpcPayment.invalidate()
      const { l2Gas, daGas } = options.fpc.gasLimits ?? FPC_DEFAULT_GAS_LIMITS
      gasSettings = { gasLimits: new Gas(daGas, l2Gas), teardownGasLimits: new Gas(0, 0) }
    } else {
      const fpc = await sponsoredFpc()
      await wallet.registerContract(fpc, SponsoredFPCContract.artifact)
      paymentMethod = new SponsoredFeePaymentMethod(fpc.address)
    }

    return {
      node,
      wallet,
      address: account.address,
      fee: { ...(paymentMethod && { paymentMethod }), ...(gasSettings && { gasSettings }) },
      ...(ticketSpent && { ticketSpent }),
      rollupVersion: await node.getVersion(),
      l1ChainId: await node.getChainId(),
      stop: () => wallet.stop(),
    }
  } catch (error) {
    await wallet.stop()
    throw error
  }
}

/** An account's keys from the hex strings a configuration holds (`Fr`/`Fq` are not a keeper's concern). */
export const accountKeysFromHex = (keys: { secret: string; salt: string; signingKey: string }) => ({
  secret: Fr.fromHexString(keys.secret),
  salt: Fr.fromHexString(keys.salt),
  signingKey: Fq.fromHexString(keys.signingKey),
})

/** The Fee Juice an address holds, in wei-like units (18 decimals): the session's account by default. Monitor an FPC's with its address. */
export const feeJuiceBalance = (session: Pick<AztecSession, 'node' | 'address'>, address: AztecAddress = session.address): Promise<bigint> =>
  getFeeJuiceBalance(address, session.node)
