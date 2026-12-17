// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { HardhatUserConfig } from 'hardhat/config'
import dotenv from 'dotenv'

import hardhatToolboxMochaEthersPlugin from '@nomicfoundation/hardhat-toolbox-mocha-ethers'

dotenv.config()

const mnemonic = process.env.MNEMONIC?.trim() || 'test test test test test test test test test test test junk'
const privateKey = process.env.PRIVATE_KEY?.trim()
const accounts = privateKey ? [privateKey] : { mnemonic }

const config: HardhatUserConfig = {
  plugins: [hardhatToolboxMochaEthersPlugin],
  networks: {
    default: {
      accounts: { mnemonic },
      chainId: 31337,
      type: 'edr-simulated',
      chainType: 'l1',
      mining: { auto: true },
    },
    // An in-process chain with mainnet's chain id, to test the constructor guards that apply only there. Never a deploy target.
    mainnetSim: {
      accounts: { mnemonic },
      chainId: 1,
      type: 'edr-simulated',
      chainType: 'l1',
      mining: { auto: true },
    },
    // The anvil L1 of `aztec start --local-network`.
    localhost: {
      accounts,
      chainId: 31337,
      type: 'http',
      url: process.env.LOCAL_RPC_URL ?? 'http://localhost:8545',
      timeout: 60000,
    },
    sepolia: {
      accounts,
      chainId: 11155111,
      type: 'http',
      url: process.env.RPC_URL ?? 'https://ethereum-sepolia-rpc.publicnode.com',
      chainType: 'l1',
      // Sepolia's base fee is a few wei, but ethers falls back to a 1 gwei tip; a fixed price in wei keeps a deploy affordable.
      ...(process.env.SEPOLIA_GAS_PRICE ? { gasPrice: BigInt(process.env.SEPOLIA_GAS_PRICE) } : {}),
    },
    // Ethereum mainnet. The RPC URL has no default: a deploy there is always deliberate (see `deploy/deploy.ts`).
    mainnet: {
      accounts,
      chainId: 1,
      type: 'http',
      url: process.env.MAINNET_RPC_URL ?? 'http://localhost:0',
      chainType: 'l1',
    },
    // A local anvil fork of mainnet (`anvil --fork-url …`): the mainnet checks and rules, nothing recorded. See `tests/mainnet-fork.test.ts`.
    mainnetFork: {
      accounts,
      chainId: 1,
      type: 'http',
      url: process.env.LOCAL_FORK_URL ?? 'http://127.0.0.1:8545',
      chainType: 'l1',
      timeout: 120000,
    },
  },
  paths: {
    artifacts: './artifacts',
    cache: './cache',
    sources: './contracts',
    tests: './tests',
  },
  solidity: {
    version: '0.8.28',
    // Interfold's own mocks, built here so the tests can stand in for Interfold and the OpenVM and data-availability verifiers.
    npmFilesToBuild: [
      '@interfold/contracts/contracts/test/MockDataAvailabilityVerifier.sol',
      '@interfold/contracts/contracts/verifiers/bfv/OpenVmBfvCiphertextVerifier.sol',
      '@interfold/contracts/contracts/verifiers/OpenVmReceiptVerifier.sol',
    ],
    settings: {
      evmVersion: 'paris',
      optimizer: { enabled: true, runs: 1 },
      // The program constructors take 14 to 16 inputs (the four availability immutables are separate inputs so that each has a
      // same-named getter for `deploy/constructor-args.ts`); the legacy code generator overflows the stack decoding them.
      viaIR: true,
      metadata: { bytecodeHash: 'none' },
    },
  },
}

export default config
