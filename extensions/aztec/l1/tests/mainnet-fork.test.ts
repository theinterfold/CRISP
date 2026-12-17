// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Rehearses the mainnet L1 sequence on an anvil fork of Ethereum mainnet, through the real command-line scripts and with the
// governance calldata sent exactly as emitted:
//   deploy -> set-l2 -> DAO calldata (executed by the impersonated proposer Safe) -> bind -> renounce.
// Nothing reaches the real chain: anvil only reads state from the upstream RPC. Skipped unless MAINNET_FORK_RPC_URL is set:
//   MAINNET_FORK_RPC_URL=https://ethereum-rpc.publicnode.com pnpm test:fork
// Optional: MAINNET_FORK_BLOCK (pin the fork), MAINNET_FORK_PORT (local anvil port, default 18545).

import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect } from 'chai'
import { Contract, JsonRpcProvider, Wallet, ZeroAddress, ZeroHash } from 'ethers'

const upstream = process.env.MAINNET_FORK_RPC_URL
const port = process.env.MAINNET_FORK_PORT ?? '18545'
const forkUrl = `http://127.0.0.1:${port}`

// The mainnet values of the deployment (see the runbook in README.md); `deploy.ts` cross-checks every one of them against the chain.
const MAINNET_ENV = {
  INTERFOLD_ADDRESS: '0x28cF63B459e6218C69EA97ea7D90541cf648c715',
  OPENVM_RECEIPT_VERIFIER: '0xaf286eD5248009B8291C6b4cDB5EfB663687A330',
  OPENVM_IMAGE_ID: '0xf810ab105e2397c44571e876baf278fc55de8202d460dcc97fdbec067c9af06f',
  DATA_AVAILABILITY_VERIFIER: '0xa80AE1D7CfcEcC4e5dE997ED6014628e6C5EBE7D',
  AZTEC_INBOX: '0x603B06cEcC1d537Aad83f1d46651e32014c5B6aD',
  AZTEC_OUTBOX: '0xFD2a12658A82d7156DA56c7A8d49A69fC966c8D1',
  AZTEC_ROLLUP_VERSION: '2070860440',
  CRISP_E3_PARAM_SET: '3',
  MIN_VOTING_DURATION: '3600',
  CRISP_REMOTE_FINALITY_WINDOW: '10800',
  CRISP_OUTPUT_PIPELINE_BUDGET: '3600',
}
const PROPOSER_SAFE = '0x8B43b2852fc5031D01DDfCDF702973D93A2FF593'
/** A field element standing in for the Aztec deploy output. */
const DUMMY_L2 = '0x0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9'

const interfoldAbi = ['function e3Programs(address) view returns (bool)']
const programAbi = [
  'function owner() view returns (address)',
  'function interfold() view returns (address)',
  'function l2Program() view returns (bytes32)',
  'function allowMockDocuments() view returns (bool)',
]

describe('Mainnet L1 sequence on an anvil fork', function () {
  let anvil: ChildProcess | undefined
  let provider: JsonRpcProvider
  let outDir: string
  let env: Record<string, string>
  let program: string
  const owner = Wallet.createRandom()

  before(async function () {
    if (!upstream) this.skip()
    this.timeout(120_000)
    const args = ['--fork-url', upstream, '--port', port, '--chain-id', '1', '--silent']
    if (process.env.MAINNET_FORK_BLOCK) args.push('--fork-block-number', process.env.MAINNET_FORK_BLOCK)
    anvil = spawn('anvil', args, { stdio: 'ignore' })
    provider = new JsonRpcProvider(forkUrl, undefined, { staticNetwork: true, batchMaxCount: 1 })
    for (let attempt = 0; ; attempt++) {
      try {
        await provider.getBlockNumber()
        break
      } catch (error) {
        if (attempt > 100) throw error
        await new Promise((resolve) => setTimeout(resolve, 500))
      }
    }
    expect((await provider.getNetwork()).chainId).to.equal(1n)
    await provider.send('anvil_setBalance', [owner.address, '0x8AC7230489E80000'])
    outDir = mkdtempSync(path.join(tmpdir(), 'crisp-aztec-fork-'))
    env = {
      ...process.env,
      ...MAINNET_ENV,
      PRIVATE_KEY: owner.privateKey,
      CRISP_INITIAL_OWNER: owner.address,
      LOCAL_FORK_URL: forkUrl,
      CRISP_GOVERNANCE_OUTPUT_DIR: outDir,
      CRISP_SEND: '',
      CRISP_CONFIRM_CHAIN_ID: '',
    } as Record<string, string>
  })

  after(function () {
    anvil?.kill()
    if (outDir) rmSync(outDir, { recursive: true, force: true })
  })

  /** Runs one of the scripts on the fork, as `pnpm` would, and returns its combined output. */
  function run(script: string, extra: Record<string, string> = {}): { ok: boolean; output: string } {
    const result = spawnSync('pnpm', ['exec', 'hardhat', 'run', `deploy/${script}.ts`, '--network', 'mainnetFork'], {
      cwd: path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'),
      env: { ...env, ...extra },
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    })
    const output = `${result.stdout}${result.stderr}`
    console.log(`\n$ ${script} ${Object.keys(extra).join(' ')}\n${output.trim().split('\n').slice(-14).join('\n')}`)
    return { ok: result.status === 0, output }
  }
  const SEND = { CRISP_SEND: 'true', CRISP_CONFIRM_CHAIN_ID: '1' }

  it('deploys only when told to send, and refuses inputs that disagree with the chain or the program kind', async function () {
    this.timeout(600_000)
    const dry = run('deploy')
    expect(dry.ok, dry.output).to.equal(true)
    expect(dry.output).to.contain('Mainnet cross-checks passed')
    expect(dry.output).to.contain('Dry run: nothing was sent')

    // Swapped Inbox and Outbox: both have code and the right version, but neither is what the canonical rollup reports.
    const swapped = run('deploy', { ...SEND, AZTEC_INBOX: MAINNET_ENV.AZTEC_OUTBOX, AZTEC_OUTBOX: MAINNET_ENV.AZTEC_INBOX })
    expect(swapped.ok).to.equal(false)
    expect(swapped.output).to.contain('Aztec Inbox is the canonical rollup inbox')
    const otherVerifier = run('deploy', { ...SEND, DATA_AVAILABILITY_VERIFIER: MAINNET_ENV.OPENVM_RECEIPT_VERIFIER })
    expect(otherVerifier.ok).to.equal(false)
    expect(otherVerifier.output).to.contain('Data-availability verifier equals the live CRISPProgram verifier')
    const votes = run('deploy', { ...SEND, CRISP_AZTEC_KIND: 'votes' })
    expect(votes.ok).to.equal(false)
    expect(votes.output).to.contain('not deployed on mainnet')
    const unconfirmed = run('deploy', { CRISP_SEND: 'true' })
    expect(unconfirmed.ok).to.equal(false)
    expect(unconfirmed.output).to.contain('CRISP_CONFIRM_CHAIN_ID=1')

    const sent = run('deploy', SEND)
    expect(sent.ok, sent.output).to.equal(true)
    program = /CRISP_AZTEC_L1_PROGRAM=(0x[0-9a-fA-F]{40})/.exec(sent.output)![1]
    env.CRISP_AZTEC_L1_PROGRAM = program
    const deployed = new Contract(program, programAbi, provider)
    expect(await deployed.owner()).to.equal(owner.address)
    expect(await deployed.allowMockDocuments()).to.equal(false)
    // Deploy-only: a deployer that is not the Interfold owner never attempts registration or binding.
    expect(await deployed.interfold()).to.equal(ZeroAddress)
    expect(await new Contract(MAINNET_ENV.INTERFOLD_ADDRESS, interfoldAbi, provider).e3Programs(program)).to.equal(false)
  })

  it('refuses wiring steps out of order, and sets the L2 address once', async function () {
    this.timeout(600_000)
    expect(run('wire-bind').output).to.contain('has not registered')
    expect(run('wire-renounce').output).to.contain('not bound')
    expect(run('register-calldata').output).to.contain('no l2Program yet')
    expect(run('wire-set-l2', SEND).output).to.contain('CRISP_AZTEC_L2_ADDRESS is required')

    const dry = run('wire-set-l2', { CRISP_AZTEC_L2_ADDRESS: DUMMY_L2 })
    expect(dry.ok, dry.output).to.equal(true)
    expect(dry.output).to.contain(DUMMY_L2)
    expect(dry.output).to.contain('Dry run: nothing was sent')
    expect(await new Contract(program, programAbi, provider).l2Program()).to.equal(ZeroHash)

    const sent = run('wire-set-l2', { ...SEND, CRISP_AZTEC_L2_ADDRESS: DUMMY_L2 })
    expect(sent.ok, sent.output).to.equal(true)
    expect(await new Contract(program, programAbi, provider).l2Program()).to.equal(DUMMY_L2)
    expect(run('wire-set-l2', { ...SEND, CRISP_AZTEC_L2_ADDRESS: DUMMY_L2 }).output).to.contain('one-shot')
  })

  it('registers through the emitted Safe transaction, then binds and renounces', async function () {
    this.timeout(600_000)
    const emitted = run('register-calldata')
    expect(emitted.ok, emitted.output).to.equal(true)
    expect(emitted.output).to.contain(`registerE3Program(${program})`)
    const builder = JSON.parse(readFileSync(path.join(outDir, 'mainnetFork-crisp-aztec-register.safe-builder.json'), 'utf8'))
    expect(builder.chainId).to.equal('1')
    expect(builder.meta.createdFromSafeAddress).to.equal(PROPOSER_SAFE)
    expect(builder.transactions).to.have.length(1)
    const [safeTx] = builder.transactions

    // The Safe's transaction, as emitted, from the Safe's address.
    await provider.send('anvil_setBalance', [PROPOSER_SAFE, '0x8AC7230489E80000'])
    await provider.send('anvil_impersonateAccount', [PROPOSER_SAFE])
    const hash: string = await provider.send('eth_sendTransaction', [
      { from: PROPOSER_SAFE, to: safeTx.to, value: `0x${BigInt(safeTx.value).toString(16)}`, data: safeTx.data },
    ])
    const receipt = await provider.waitForTransaction(hash)
    expect(receipt!.status).to.equal(1)
    expect(await new Contract(MAINNET_ENV.INTERFOLD_ADDRESS, interfoldAbi, provider).e3Programs(program)).to.equal(true)

    const bindDry = run('wire-bind')
    expect(bindDry.ok, bindDry.output).to.equal(true)
    expect(await new Contract(program, programAbi, provider).interfold()).to.equal(ZeroAddress)
    expect(run('wire-bind', SEND).ok).to.equal(true)
    expect(await new Contract(program, programAbi, provider).interfold()).to.equal(MAINNET_ENV.INTERFOLD_ADDRESS)

    expect(run('wire-renounce').ok).to.equal(true)
    expect(await new Contract(program, programAbi, provider).owner()).to.equal(owner.address)
    expect(run('wire-renounce', SEND).ok).to.equal(true)
    const done = new Contract(program, programAbi, provider)
    expect(await done.owner()).to.equal(ZeroAddress)
    expect(await done.l2Program()).to.equal(DUMMY_L2)
    expect(await done.interfold()).to.equal(MAINNET_ENV.INTERFOLD_ADDRESS)
  })
})
