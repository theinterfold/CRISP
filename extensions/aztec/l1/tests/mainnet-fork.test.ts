// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Rehearses the mainnet L1 sequence on an anvil fork of Ethereum mainnet, through the real command-line scripts and with the
// governance calldata sent exactly as emitted:
//   deploy guest B's receipt verifier -> deploy the program -> set-l2 -> DAO calldata (executed by the impersonated proposer Safe
//   through the Aragon Admin plugin) -> bind -> renounce -> read back the state, the quote and the real-proof checks.
// Nothing reaches the real chain: anvil only reads state from the upstream RPC. Skipped unless MAINNET_FORK_RPC_URL is set:
//   MAINNET_FORK_RPC_URL=https://ethereum-rpc.publicnode.com pnpm test:fork
// Optional: MAINNET_FORK_BLOCK (pin the fork), MAINNET_FORK_PORT (anvil's port; default a free one, and a port that is taken is an
// error, so another node on the machine is never touched or reused). The deploy inputs come from deploy/mainnet-inputs.json; an
// environment variable of the same name overrides one.

import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect } from 'chai'
import { AbiCoder, Contract, ContractFactory, JsonRpcProvider, sha256, Wallet, ZeroAddress, ZeroHash } from 'ethers'
import { MAINNET_INPUTS } from '../deploy/mainnet'
import { readOpenVmImages } from '../deploy/openvm-images'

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
  'function openVmVerifier() view returns (address)',
  'function imageId() view returns (bytes32)',
  'function availReceiptVerifier() view returns (address)',
  'function availImageId() view returns (bytes32)',
  'function dataAvailabilityVerifier() view returns (address)',
  'function outputPipelineBudget() view returns (uint256)',
  'function remoteFinalityWindow() view returns (uint256)',
  'function expectedParamsHash() view returns (bytes32)',
]
const receiptAbi = [
  'function verify(bytes seal, bytes32 imageId, bytes32 journalDigest) view',
  'function verifier() view returns (address)',
  'function appExeCommit() view returns (bytes32)',
  'function appVmCommit() view returns (bytes32)',
  'function imageId() view returns (bytes32)',
]
// A real proof of guest B for three inputs, made with the pinned executable: see the file.
const proofN3 = JSON.parse(readFileSync(new URL('./fixtures/guest-avail-n3.json', import.meta.url), 'utf8')) as {
  appExeCommit: string
  journal: string
  proofData: string
}
const sealOf = (proofData: string) => AbiCoder.defaultAbiCoder().encode(['uint8', 'bytes'], [1, proofData])
const interfoldQuoteAbi = [
  'function getE3Quote((uint8 committeeSize, uint256[2] inputWindow, address e3Program, uint8 paramSet, bytes computeProviderParams, bytes customParams, address expectedFeeToken, bytes32 expectedCryptoConfigId, uint256 maxFee) params) view returns (uint256)',
  'function getTimeoutConfig() view returns ((uint256 dkgWindow, uint256 computeWindow, uint256 decryptionWindow))',
  'function feeToken() view returns (address)',
]

/** `wanted`, or a port nothing listens on right now: a taken `wanted` is an error, never a node to reuse. */
function freePort(wanted = 0): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.once('error', (error) => reject(new Error(`Port ${wanted} is not free: ${error.message}`)))
    server.listen(wanted, '127.0.0.1', () => {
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
    const port = await freePort(Number(process.env.MAINNET_FORK_PORT ?? 0))
    const forkUrl = `http://127.0.0.1:${port}`
    const args = ['--fork-url', upstream, '--port', String(port), '--chain-id', '1', '--silent']
    if (process.env.MAINNET_FORK_BLOCK) args.push('--fork-block-number', process.env.MAINNET_FORK_BLOCK)
    anvil = spawn('anvil', args, { stdio: ['ignore', 'ignore', 'pipe'] })
    anvil.stderr!.on('data', (chunk) => (anvilStderr = `${anvilStderr}${chunk}`.slice(-2000)))
    anvil.once('exit', (code, signal) => (anvilExit = `code ${code}, signal ${signal}: ${anvilStderr}`))
    // Without anvil on the PATH there is no 'exit', only 'error'.
    anvil.once('error', (error) => (anvilExit = `could not start anvil: ${error.message}`))
    provider = new JsonRpcProvider(forkUrl, undefined, { staticNetwork: true, batchMaxCount: 1 })
    try {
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
    } catch (error) {
      // The provider keeps retrying its connection and would keep the process alive: stop everything before failing the suite.
      provider.destroy()
      anvil.kill()
      throw error
    }
    expect((await provider.getNetwork()).chainId).to.equal(1n)
    await provider.send('anvil_setBalance', [owner.address, '0x8AC7230489E80000'])
    outDir = mkdtempSync(path.join(tmpdir(), 'crisp-aztec-fork-'))

    env = {
      ...process.env,
      ...MAINNET_ENV,
      // Whether or not the file pins it yet, the rehearsal starts without one and deploys its own first.
      OPENVM_AVAIL_RECEIPT_VERIFIER: '',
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
    provider?.destroy()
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

  it("deploys the availability guest's receipt verifier from the pins, and only when told to send", async function () {
    this.timeout(600_000)
    const guest = readOpenVmImages().guests['guest-avail']
    const nonce = await provider.getTransactionCount(owner.address)
    const dry = run('deploy-receipt-verifier')
    expect(dry.ok, dry.output).to.equal(true)
    expect(dry.output).to.contain('Cross-checks passed')
    expect(dry.output).to.contain('The compiled constructor returns the live compute verifier code byte for byte')
    expect(dry.output).to.contain('Dry run: nothing was sent')
    expect(await provider.getTransactionCount(owner.address)).to.equal(nonce)
    expect(run('deploy-receipt-verifier', { CRISP_SEND: 'true' }).output).to.contain('CRISP_CONFIRM_CHAIN_ID=1')

    const sent = run('deploy-receipt-verifier', SEND)
    expect(sent.ok, sent.output).to.equal(true)
    const address = /OPENVM_AVAIL_RECEIPT_VERIFIER=(0x[0-9a-fA-F]{40})/.exec(sent.output)![1]
    const deployed = new Contract(address, receiptAbi, provider)
    expect(await deployed.imageId()).to.equal(guest.image_id)
    expect(await deployed.appExeCommit()).to.equal(guest.exe_commit)
    expect(await deployed.appVmCommit()).to.equal(guest.vm_commit)
    expect(await deployed.verifier()).to.equal(readOpenVmImages().halo2_verifier)
    env.OPENVM_AVAIL_RECEIPT_VERIFIER = address

    // An impostor with every getter right (verifier, commitments, image id) and code that accepts any proof is refused, by the verifier
    // command and by the program deploy.
    const impostorArtifact = JSON.parse(
      readFileSync(
        new URL('../artifacts/contracts/test/ImpostorReceiptVerifier.sol/ImpostorReceiptVerifier.json', import.meta.url),
        'utf8',
      ),
    )
    const impostorFactory = new ContractFactory(impostorArtifact.abi, impostorArtifact.bytecode, owner.connect(provider))
    const impostor = await impostorFactory.deploy(readOpenVmImages().halo2_verifier, guest.exe_commit, guest.vm_commit, guest.image_id)
    await impostor.waitForDeployment()
    const impostorAddress = await impostor.getAddress()
    expect(await new Contract(impostorAddress, receiptAbi, provider).imageId()).to.equal(guest.image_id)
    const impostorVerifier = run('deploy-receipt-verifier', { OPENVM_AVAIL_RECEIPT_VERIFIER: impostorAddress })
    expect(impostorVerifier.ok).to.equal(false)
    expect(impostorVerifier.output).to.contain('Deployed verifier: runtime code equals the constructor output byte for byte')
    const impostorProgram = run('deploy', { ...SEND, OPENVM_AVAIL_RECEIPT_VERIFIER: impostorAddress })
    expect(impostorProgram.ok).to.equal(false)
    expect(impostorProgram.output).to.contain('The availability receipt verifier code equals the OpenVmReceiptVerifier constructor output')

    // The crafted case: the genuine runtime code with only the Halo2 verifier address that `verify` calls replaced by a contract that
    // does nothing (an immutable sits at two offsets, the getter's and `verify`'s; the getter's is left alone, so every getter answers
    // right and a check that blanks the immutables, or reads the getters, sees nothing). Refused by both commands.
    const halo2Word = readOpenVmImages().halo2_verifier.toLowerCase().slice(2).padStart(64, '0')
    const stop = '0x00000000000000000000000000000000000057a9'
    await provider.send('anvil_setCode', [stop, '0x00'])
    const genuine = (await provider.getCode(address)).toLowerCase()
    const spots = [...genuine.matchAll(new RegExp(halo2Word, 'g'))].map((match) => match.index!)
    expect(spots, 'the Halo2 verifier address appears at two offsets').to.have.length(2)
    const crafted = `${genuine.slice(0, spots[1])}${stop.slice(2).padStart(64, '0')}${genuine.slice(spots[1] + 64)}`
    const craftedAddress = '0x00000000000000000000000000000000000c0de1'
    await provider.send('anvil_setCode', [craftedAddress, crafted])
    const craftedDeployed = new Contract(craftedAddress, receiptAbi, provider)
    expect(await craftedDeployed.verifier()).to.equal(readOpenVmImages().halo2_verifier)
    expect(await craftedDeployed.imageId()).to.equal(guest.image_id)
    const craftedVerifier = run('deploy-receipt-verifier', { OPENVM_AVAIL_RECEIPT_VERIFIER: craftedAddress })
    expect(craftedVerifier.ok).to.equal(false)
    expect(craftedVerifier.output).to.contain('Deployed verifier: runtime code equals the constructor output byte for byte')
    const craftedProgram = run('deploy', { ...SEND, OPENVM_AVAIL_RECEIPT_VERIFIER: craftedAddress })
    expect(craftedProgram.ok).to.equal(false)
    expect(craftedProgram.output).to.contain('The availability receipt verifier code equals the OpenVmReceiptVerifier constructor output')

    // A rerun finds it, and an address that is not guest B's verifier (here the compute guest's) is refused.
    expect(run('deploy-receipt-verifier').output).to.contain('Already deployed and correct')
    const wrong = run('deploy-receipt-verifier', { OPENVM_AVAIL_RECEIPT_VERIFIER: MAINNET_ENV.OPENVM_RECEIPT_VERIFIER })
    expect(wrong.ok).to.equal(false)
    expect(wrong.output).to.contain("is not the availability guest's receipt verifier")
  })

  it('verifies a real proof of guest B for three inputs on the new verifier, and nothing tampered', async function () {
    const guest = readOpenVmImages().guests['guest-avail']
    expect(proofN3.appExeCommit).to.equal(guest.exe_commit)
    const verifier = new Contract(env.OPENVM_AVAIL_RECEIPT_VERIFIER, receiptAbi, provider)
    const digest = sha256(proofN3.journal)
    const seal = sealOf(proofN3.proofData)
    const reverts = async (call: Promise<unknown>) => {
      let failed = false
      try {
        await call
      } catch {
        failed = true
      }
      expect(failed, 'the call should revert').to.equal(true)
    }

    await verifier.verify.staticCall(seal, guest.image_id, digest)
    // One flipped bit in the middle of the proof, then the journal digest of another round, then the wrong identities.
    const bytes = Buffer.from(proofN3.proofData.slice(2), 'hex')
    bytes[bytes.length >> 1] ^= 1
    await reverts(verifier.verify.staticCall(sealOf(`0x${bytes.toString('hex')}`), guest.image_id, digest))
    await reverts(verifier.verify.staticCall(seal, guest.image_id, sha256(`${proofN3.journal}00`)))
    await reverts(verifier.verify.staticCall(seal, readOpenVmImages().guests.guest.image_id, digest))
    // The compute guest's live verifier cannot be made to accept guest B's proof, under either identity.
    const compute = new Contract(MAINNET_ENV.OPENVM_RECEIPT_VERIFIER, receiptAbi, provider)
    await reverts(compute.verify.staticCall(seal, guest.image_id, digest))
    await reverts(compute.verify.staticCall(seal, MAINNET_ENV.OPENVM_IMAGE_ID, digest))
  })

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

    // Read the whole configuration back from the chain.
    const images = readOpenVmImages()
    const state = {
      registered: await new Contract(MAINNET_ENV.INTERFOLD_ADDRESS, interfoldAbi, provider).e3Programs(program),
      openVmVerifier: await done.openVmVerifier(),
      imageId: await done.imageId(),
      availReceiptVerifier: await done.availReceiptVerifier(),
      availImageId: await done.availImageId(),
      dataAvailabilityVerifier: await done.dataAvailabilityVerifier(),
      expectedParamsHash: await done.expectedParamsHash(),
    }
    expect(state.registered).to.equal(true)
    expect(state.openVmVerifier).to.equal(MAINNET_ENV.OPENVM_RECEIPT_VERIFIER)
    expect(state.imageId).to.equal(images.guests.guest.image_id)
    expect(state.availReceiptVerifier).to.equal(env.OPENVM_AVAIL_RECEIPT_VERIFIER)
    expect(state.availImageId).to.equal(images.guests['guest-avail'].image_id)
    expect(state.dataAvailabilityVerifier).to.equal(MAINNET_ENV.DATA_AVAILABILITY_VERIFIER)
    expect(await done.outputPipelineBudget()).to.equal(BigInt(MAINNET_INPUTS.CRISP_OUTPUT_PIPELINE_BUDGET))
    console.log(`\nProgram ${program}: ${JSON.stringify(state)}`)

    // The compute window the Interfold grants covers finality plus the pipeline budget, so `validate` accepts a round of this program,
    // and the Interfold quotes one (a request itself would need the fee token and a committee: not rehearsed).
    const interfold = new Contract(MAINNET_ENV.INTERFOLD_ADDRESS, interfoldQuoteAbi, provider)
    const { computeWindow } = await interfold.getTimeoutConfig()
    expect(computeWindow).to.be.gte(
      BigInt(MAINNET_INPUTS.CRISP_REMOTE_FINALITY_WINDOW) + BigInt(MAINNET_INPUTS.CRISP_OUTPUT_PIPELINE_BUDGET),
    )
    const now = (await provider.getBlock('latest'))!.timestamp
    const quote = await interfold.getE3Quote({
      committeeSize: 2,
      inputWindow: [now + 25_800 + 3600, now + 25_800 + 3600 + 4 * 3600],
      e3Program: program,
      paramSet: Number(MAINNET_INPUTS.CRISP_E3_PARAM_SET),
      computeProviderParams: '0x',
      customParams: '0x',
      expectedFeeToken: await interfold.feeToken(),
      expectedCryptoConfigId: '0x41d2f2a41bfb17dfb292332d8283b3a9238f9fa8fdc4eecf87de4d777f95c891',
      maxFee: 10n ** 30n,
    })
    console.log(`getE3Quote (Small, param set 3, 4 h window): ${quote} (${Number(quote / 10n ** 16n) / 100} USDS)`)
    expect(quote > 0n).to.equal(true)
  })
})
