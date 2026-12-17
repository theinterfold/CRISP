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
// Optional: MAINNET_FORK_BLOCK (pin the fork). The deploy inputs come from deploy/mainnet-inputs.json; an environment variable of
// the same name overrides one (OPENVM_RECEIPT_VERIFIER and OPENVM_IMAGE_ID rehearse a new verifier that exists on the upstream
// chain). Anvil listens on a free port, so another node on the machine is never touched or reused.

import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect } from 'chai'
import { Contract, ContractFactory, JsonRpcProvider, Wallet, ZeroAddress, ZeroHash } from 'ethers'
import { MAINNET_INPUTS } from '../deploy/mainnet'

const upstream = process.env.MAINNET_FORK_RPC_URL

// The deploy inputs: the reviewed mainnet values, unless the environment overrides one. `deploy.ts` cross-checks them against the chain.
const MAINNET_ENV: Record<string, string> = Object.fromEntries(
  Object.entries(MAINNET_INPUTS).map(([name, value]) => [name, process.env[name] ?? value]),
)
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

/** A port nothing listens on right now. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as { port: number }
      server.close(() => resolve(port))
    })
  })
}

describe('Mainnet L1 sequence on an anvil fork', function () {
  let anvil: ChildProcess | undefined
  // Why anvil stopped, if it did: reported after every test, because a script run blocks the event loop and hides the exit.
  let anvilExit: string | undefined
  let anvilStderr = ''
  let provider: JsonRpcProvider
  let outDir: string
  let env: Record<string, string>
  let program: string
  const owner = Wallet.createRandom()

  before(async function () {
    if (!upstream) this.skip()
    this.timeout(120_000)
    const port = await freePort()
    const forkUrl = `http://127.0.0.1:${port}`
    const args = ['--fork-url', upstream, '--port', String(port), '--chain-id', '1', '--silent']
    if (process.env.MAINNET_FORK_BLOCK) args.push('--fork-block-number', process.env.MAINNET_FORK_BLOCK)
    anvil = spawn('anvil', args, { stdio: ['ignore', 'ignore', 'pipe'] })
    anvil.stderr!.on('data', (chunk) => (anvilStderr = `${anvilStderr}${chunk}`.slice(-2000)))
    anvil.once('exit', (code, signal) => (anvilExit = `code ${code}, signal ${signal}: ${anvilStderr}`))
    provider = new JsonRpcProvider(forkUrl, undefined, { staticNetwork: true, batchMaxCount: 1 })
    for (let attempt = 0; ; attempt++) {
      if (anvilExit) throw new Error(`anvil exited before it was ready (${anvilExit}); is it installed, and is the fork RPC reachable?`)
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

    // The availability guest's receipt verifier is not deployed on mainnet yet: rehearse with one built from the live Halo2 verifier
    // and VM commit and a stand-in executable commit, the shape the real one will have.
    const live = new Contract(
      MAINNET_ENV.OPENVM_RECEIPT_VERIFIER,
      ['function verifier() view returns (address)', 'function appVmCommit() view returns (bytes32)'],
      provider,
    )
    const artifact = JSON.parse(
      readFileSync(
        new URL(
          '../artifacts/@interfold/contracts/contracts/verifiers/OpenVmReceiptVerifier.sol/OpenVmReceiptVerifier.json',
          import.meta.url,
        ),
        'utf8',
      ),
    )
    const availVerifier = await new ContractFactory(artifact.abi, artifact.bytecode, owner.connect(provider)).deploy(
      await live.verifier(),
      `0x${'00'.repeat(31)}01`,
      await live.appVmCommit(),
    )
    await availVerifier.waitForDeployment()
    const availAddress = await availVerifier.getAddress()

    env = {
      ...process.env,
      ...MAINNET_ENV,
      OPENVM_AVAIL_RECEIPT_VERIFIER: availAddress,
      OPENVM_AVAIL_IMAGE_ID: await new Contract(availAddress, ['function imageId() view returns (bytes32)'], provider).imageId(),
      PRIVATE_KEY: owner.privateKey,
      CRISP_INITIAL_OWNER: owner.address,
      LOCAL_FORK_URL: forkUrl,
      CRISP_GOVERNANCE_OUTPUT_DIR: outDir,
      CRISP_SEND: '',
      CRISP_CONFIRM_CHAIN_ID: '',
    } as Record<string, string>
  })

  afterEach(function () {
    if (anvilExit) throw new Error(`anvil exited during the test (${anvilExit})`)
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
    expect(dry.output).to.contain('For reference')
    expect(dry.output).to.contain('Dry run: nothing was sent')

    // Swapped Inbox and Outbox: both have code and the right version, but neither is what the canonical rollup reports.
    const swapped = run('deploy', { ...SEND, AZTEC_INBOX: MAINNET_ENV.AZTEC_OUTBOX, AZTEC_OUTBOX: MAINNET_ENV.AZTEC_INBOX })
    expect(swapped.ok).to.equal(false)
    expect(swapped.output).to.contain('Aztec Inbox is the canonical rollup inbox')
    const otherDa = run('deploy', { ...SEND, DATA_AVAILABILITY_VERIFIER: MAINNET_ENV.OPENVM_RECEIPT_VERIFIER })
    expect(otherDa.ok).to.equal(false)
    expect(otherDa.output).to.contain('Data-availability verifier is the reviewed pin')
    const otherVectorx = run('deploy', { ...SEND, AVAIL_VECTORX: MAINNET_ENV.AVAIL_BRIDGE })
    expect(otherVectorx.ok).to.equal(false)
    expect(otherVectorx.output).to.contain('AVAIL_VECTORX is the VectorX of the data-availability verifier')
    const computeAsAvail = run('deploy', {
      ...SEND,
      OPENVM_AVAIL_RECEIPT_VERIFIER: MAINNET_ENV.OPENVM_RECEIPT_VERIFIER,
      OPENVM_AVAIL_IMAGE_ID: MAINNET_ENV.OPENVM_IMAGE_ID,
    })
    expect(computeAsAvail.ok).to.equal(false)
    expect(computeAsAvail.output).to.contain('The availability guest is the compute guest')
    const votes = run('deploy', { ...SEND, CRISP_AZTEC_KIND: 'votes' })
    expect(votes.ok).to.equal(false)
    expect(votes.output).to.contain('not deployed on mainnet')
    // An override is allowed on the fork and printed, with the constructor arguments in force.
    const shorter = run('deploy', { CRISP_REMOTE_FINALITY_WINDOW: '7200' })
    expect(shorter.ok, shorter.output).to.equal(true)
    expect(shorter.output).to.contain('Overriding reviewed inputs')
    expect(shorter.output).to.contain(`CRISP_REMOTE_FINALITY_WINDOW=7200 (reviewed: ${MAINNET_INPUTS.CRISP_REMOTE_FINALITY_WINDOW})`)
    expect(shorter.output).to.contain('remoteFinalityWindow: 7200')
    expect(dry.output).to.contain(`openVmVerifier: ${MAINNET_ENV.OPENVM_RECEIPT_VERIFIER}`)
    expect(dry.output).to.contain(`availBridge: ${MAINNET_ENV.AVAIL_BRIDGE}`)
    // A made-up image id is printed as an override before the verifier's own image id refuses it.
    const otherImage = run('deploy', { ...SEND, OPENVM_IMAGE_ID: `0x${'11'.repeat(32)}` })
    expect(otherImage.ok).to.equal(false)
    expect(otherImage.output).to.contain(`OPENVM_IMAGE_ID=0x${'11'.repeat(32)} (reviewed: ${MAINNET_INPUTS.OPENVM_IMAGE_ID})`)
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
    // 31 bytes: the last byte is missing, and the call is one-shot.
    expect(run('wire-set-l2', { ...SEND, CRISP_AZTEC_L2_ADDRESS: DUMMY_L2.slice(0, -2) }).output).to.contain('exactly 32 bytes')
    expect(await new Contract(program, programAbi, provider).l2Program()).to.equal(ZeroHash)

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
    expect(emitted.output).to.contain(
      `expectedParamsHash equals keccak256(Interfold.paramSetRegistry(${MAINNET_INPUTS.CRISP_E3_PARAM_SET}))`,
    )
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
