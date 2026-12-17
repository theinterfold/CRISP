// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { getAddress } from 'ethers'
import { connect, programAddress } from './context'
import { MAINNET } from './mainnet'
import { readCrispDeployment } from './networks'
import { DRY_RUN_HINT, isMainnetRules, sendEnabled } from './safety'

/** Aztec addresses are BN254 field elements; `setL2Program` rejects anything at or above the modulus. */
const FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

/**
 * The Aztec deployment reviewed with the mainnet inputs of the Aztec driver (`extensions/aztec/e2e/mainnet-inputs.json`): the L1 program and the
 * `crisp_aztec` address it is to be wired to. Both are empty until the Aztec side is deployed and a reviewed change pins them.
 */
const reviewedAztecDeployment = (): { l1Program: string; expectedAddress: string } =>
  JSON.parse(readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '../../e2e/mainnet-inputs.json'), 'utf8')).crispAztec

export type WireAction = 'set-l2' | 'bind' | 'renounce'

/**
 * The three one-time calls on a deployed `CRISPAztecProgram`, each its own command with its pre-checks run first:
 * `pnpm wire:set-l2`, `pnpm wire:bind` and `pnpm wire:renounce` (mainnet; `hardhat run deploy/wire-<command>.ts --network <name>`
 * elsewhere). Each is a dry run (the call is simulated from the signer and nothing is sent) unless `CRISP_SEND=true`; on chain id 1
 * `CRISP_CONFIRM_CHAIN_ID=1` is also required.
 *
 * Environment: `CRISP_AZTEC_L1_PROGRAM` (default: the program recorded for the network), `PRIVATE_KEY` or `MNEMONIC` of the
 * program owner, and per command:
 * - `set-l2`: `CRISP_AZTEC_L2_ADDRESS`, the `crisp_aztec` address the Aztec deploy printed. One shot, and the chain cannot check it:
 *   compare the address printed here with the Aztec deploy output before sending.
 * - `bind`: needs the DAO to have registered the program (`Interfold.e3Programs(program)`). The Interfold is the one in
 *   `mainnet.ts` on mainnet (`INTERFOLD_ADDRESS` may only repeat it) and `INTERFOLD_ADDRESS` or the CRISP record elsewhere.
 * - `renounce`: needs the Interfold bound and `l2Program` set; afterwards nobody can change either.
 */
export async function wire(action: WireAction): Promise<void> {
  const { ethers, chain, chainId, signerAddress } = await connect()
  const mainnet = isMainnetRules(chain)
  const send = sendEnabled(chainId)
  const address = programAddress(chain)
  if ((await ethers.provider.getCode(address)) === '0x') throw new Error(`${address} has no code on ${chain}`)
  const program = await ethers.getContractAt('CRISPAztecProgram', address)

  if (mainnet && (await program.allowMockDocuments())) throw new Error(`${address} accepts mock documents; never wire it on mainnet`)
  const owner: string = await program.owner()
  if (owner.toLowerCase() !== signerAddress.toLowerCase()) {
    throw new Error(
      owner === ethers.ZeroAddress
        ? `${address} has no owner any more (ownership was renounced); there is nothing left to call`
        : `The program owner is ${owner}, the signer is ${signerAddress}`,
    )
  }

  const interfoldAddress = (): string => {
    const given = process.env.INTERFOLD_ADDRESS
    if (mainnet) {
      if (given && getAddress(given) !== MAINNET.interfold)
        throw new Error(`INTERFOLD_ADDRESS ${given} is not the mainnet Interfold ${MAINNET.interfold}`)
      return MAINNET.interfold
    }
    const found = given ?? readCrispDeployment(chain, 'Interfold')?.address
    if (!found) throw new Error('Set INTERFOLD_ADDRESS: no Interfold is recorded for this network')
    return getAddress(found)
  }

  const l2Program: string = await program.l2Program()
  const bound: string = await program.interfold()
  console.log(`${action} on ${chain} (chain id ${chainId}): program ${address}, owner ${owner}, interfold ${bound}, l2Program ${l2Program}`)

  let call: { name: 'setL2Program' | 'bindInterfold' | 'renounceOwnership'; args: string[] }
  switch (action) {
    case 'set-l2': {
      const given = process.env.CRISP_AZTEC_L2_ADDRESS
      if (!given) throw new Error('CRISP_AZTEC_L2_ADDRESS is required: the crisp_aztec address printed by the Aztec deploy')
      // A shorter value would be zero-padded into a different, valid-looking address, and this call is one-shot.
      if (!ethers.isHexString(given, 32)) {
        throw new Error(`CRISP_AZTEC_L2_ADDRESS must be exactly 32 bytes (0x and 64 hex characters), got ${given}`)
      }
      const l2 = given.toLowerCase()
      if (BigInt(l2) === 0n || BigInt(l2) >= FIELD_MODULUS)
        throw new Error(`${given} is not a valid Aztec address (zero or not a field element)`)
      // On the real mainnet the address is the one the Aztec driver's reviewed inputs pin (the chain cannot check it, this one-shot call is the last chance).
      if (chain === 'mainnet') {
        const reviewed = reviewedAztecDeployment()
        if (!reviewed.expectedAddress)
          throw new Error(
            'extensions/aztec/e2e/mainnet-inputs.json has no reviewed crispAztec.expectedAddress yet: pin it in a reviewed commit first',
          )
        if (BigInt(reviewed.expectedAddress) !== BigInt(l2))
          throw new Error(
            `CRISP_AZTEC_L2_ADDRESS ${given} is not the reviewed crispAztec.expectedAddress ${reviewed.expectedAddress} (extensions/aztec/e2e/mainnet-inputs.json)`,
          )
        if (!reviewed.l1Program)
          throw new Error(
            'extensions/aztec/e2e/mainnet-inputs.json has no reviewed crispAztec.l1Program yet: pin it (with expectedAddress) in a reviewed commit first',
          )
        if (getAddress(reviewed.l1Program) !== getAddress(address))
          throw new Error(`The reviewed Aztec deployment is wired to ${reviewed.l1Program}, not to this program ${address}`)
      }
      if (l2Program !== ethers.ZeroHash) throw new Error(`setL2Program is one-shot and the program already has ${l2Program}`)
      console.log(
        `L2 address to set: ${l2}\nCompare it with the Aztec deploy output character by character: it cannot be changed or checked on chain.`,
      )
      call = { name: 'setL2Program', args: [l2] }
      break
    }
    case 'bind': {
      const interfold = interfoldAddress()
      if (bound !== ethers.ZeroAddress) {
        if (bound.toLowerCase() !== interfold.toLowerCase()) throw new Error(`The program is already bound to ${bound}, not ${interfold}`)
        console.log('The program is already bound to this Interfold; nothing to do.')
        return
      }
      const registry = new ethers.Contract(interfold, ['function e3Programs(address) view returns (bool)'], ethers.provider)
      if (!(await registry.e3Programs(address))) {
        throw new Error(
          `Interfold ${interfold} has not registered ${address} yet: the DAO must execute registerE3Program first (pnpm governance:register-calldata)`,
        )
      }
      if (l2Program === ethers.ZeroHash) console.log('Note: l2Program is not set yet; renounce needs it.')
      call = { name: 'bindInterfold', args: [interfold] }
      break
    }
    case 'renounce': {
      if (bound === ethers.ZeroAddress) throw new Error('The program is not bound to an Interfold yet; run wire:bind first')
      if (mainnet && bound.toLowerCase() !== MAINNET.interfold.toLowerCase())
        throw new Error(`The program is bound to ${bound}, not the mainnet Interfold`)
      if (l2Program === ethers.ZeroHash) throw new Error('l2Program is not set yet; run wire:set-l2 first')
      console.log('Renouncing is irreversible: afterwards neither bindInterfold nor setL2Program can ever be called again.')
      call = { name: 'renounceOwnership', args: [] }
      break
    }
  }

  // Simulate from the signer first: the same revert reasons a real send would hit, without paying for it.
  const method = program.getFunction(call.name)
  await method.staticCall(...call.args)
  const gas = await method.estimateGas(...call.args)
  console.log(`${call.name}(${call.args.join(', ')}) simulates fine (${gas} gas).`)
  if (!send) {
    console.log(DRY_RUN_HINT)
    return
  }
  const receipt = await (await method(...call.args)).wait()
  console.log(`${call.name} sent in ${receipt!.hash} (block ${receipt!.blockNumber}).`)
}
