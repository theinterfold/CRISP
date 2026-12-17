// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { getAddress } from 'ethers'
import hre from 'hardhat'
import { readDeployment } from './networks'
import { assertAnvil, isMainnetRules } from './safety'

/** The first account of the public Hardhat test mnemonic: anyone can sign as it. */
const PUBLIC_HARDHAT_ACCOUNT = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266'

/** The network the script runs on, with the signer, after the checks that apply to chain id 1. */
export async function connect() {
  const { ethers } = await hre.network.connect()
  const chain = hre.globalOptions.network ?? 'localhost'
  const chainId = (await ethers.provider.getNetwork()).chainId
  if (chain !== 'localhost' && chain !== 'sepolia' && !isMainnetRules(chain)) {
    throw new Error(`Unsupported network ${chain}; use localhost, sepolia or mainnet`)
  }
  if (chain === 'sepolia' && chainId !== 11155111n) throw new Error(`Network sepolia is chain ${chainId}, expected 11155111`)
  if (isMainnetRules(chain) && chainId !== 1n) throw new Error(`Network ${chain} is chain ${chainId}, expected 1`)
  if (chain === 'mainnetFork') await assertAnvil(ethers.provider)
  const [signer] = await ethers.getSigners()
  const signerAddress = await signer.getAddress()
  if (isMainnetRules(chain)) {
    // Without these the config falls back to the public test mnemonic, whose address anyone can spend from.
    if (!process.env.PRIVATE_KEY?.trim() && !process.env.MNEMONIC?.trim()) throw new Error('PRIVATE_KEY or MNEMONIC is required on mainnet')
    if (signerAddress.toLowerCase() === PUBLIC_HARDHAT_ACCOUNT) {
      throw new Error('The public Hardhat test account cannot sign on mainnet; set PRIVATE_KEY or MNEMONIC to your own signer')
    }
  }
  return { ethers, chain, chainId, signer, signerAddress }
}

/** The program the wiring and governance commands act on: `CRISP_AZTEC_L1_PROGRAM`, else the one recorded for the network. */
export function programAddress(chain: string): string {
  const address = process.env.CRISP_AZTEC_L1_PROGRAM ?? readDeployment(chain, 'CRISPAztecProgram')?.address
  if (!address) throw new Error(`Set CRISP_AZTEC_L1_PROGRAM: no CRISPAztecProgram is recorded for ${chain}`)
  return getAddress(address)
}
