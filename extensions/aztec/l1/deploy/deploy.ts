// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { connect } from './context'
import { crossCheckMainnet } from './mainnet'
import { type AztecBridge, localAztecBridge, readCrispDeployment, readDeployment, SEPOLIA_AZTEC, storeDeployment } from './networks'
import { DRY_RUN_HINT, isMainnetRules, sendEnabled } from './safety'

/** Same minimum as `CRISPProgram`: voting must last an hour, and start after the worst-case committee setup. */
const MIN_VOTING_DURATION = 3600n
/**
 * Aztec testnet: the rollup accepts an epoch proof up to two epochs after the epoch ends, and the ROOT message is
 * only consumable once that proof lands in the Outbox. Two proof windows plus margin, so that a root submitted at the
 * end of the window still lands before Interfold's compute deadline.
 */
const SEPOLIA_REMOTE_FINALITY_WINDOW = 10_800n
/**
 * What the compute side needs once the root is on L1: re-ingest from proven blocks, FHE sum, OpenVM proof, Avail + VectorX
 * attestation, `publishCiphertextOutput`. `validate` requires `computeWindow >= finality window + this`.
 */
const SEPOLIA_OUTPUT_PIPELINE_BUDGET = 3_600n
/** `BfvProtocol` param set indices of Interfold: insecure-64 is the dev preset, secure-8192 the production one. */
const INSECURE_64_PARAM_SET = 4
const SECURE_8192_PARAM_SET = 3
const interfoldAbi = [
  'function owner() view returns (address)',
  'function e3Programs(address) view returns (bool)',
  'function registerE3Program(address)',
  'function getCiphertextVerifier(bytes32) view returns (address)',
  'function paramSetRegistry(uint8) view returns (bytes)',
]

/** The first of `names` the CRISP deploy recorded for `chain` that has code on this chain. */
async function recordedContract(ethers: any, chain: string, names: string[], what: string): Promise<string> {
  const live: string[] = []
  for (const name of names) {
    const record = readCrispDeployment(chain, name)
    if (record && (await ethers.provider.getCode(record.address)) !== '0x') live.push(record.address)
  }
  if (live.length !== 1) {
    throw new Error(
      `Expected exactly one deployed ${what} (${names.join(' or ')}) recorded by the CRISP deploy for ${chain}, found ${live.length}. ` +
        'Run the CRISP deploy first, or set the address through the environment.',
    )
  }
  return live[0]
}

function required(name: string): string {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required on mainnet`)
  return value
}

/**
 * Deploys `CRISPAztecProgram` (or, with `CRISP_AZTEC_KIND=votes`, `CRISPAztecVotesProgram`) next to an existing Interfold + CRISP stack and registers it with Interfold.
 *
 * Environment (all optional unless stated; `mainnet` is stricter, see below):
 * - `OPENVM_RECEIPT_VERIFIER`, `DATA_AVAILABILITY_VERIFIER`, `INTERFOLD_ADDRESS`: override the CRISP deploy record.
 * - `AZTEC_NODE_URL` (localhost only, default http://localhost:8080): where to read the Inbox/Outbox/version.
 * - `MIN_VOTING_DURATION`: seconds; 0 disables the timing checks (local network only). Default: 0 on localhost, 3600 on Sepolia.
 * - `CRISP_REMOTE_FINALITY_WINDOW`: seconds Interfold's compute window must cover for the Aztec round to close and settle
 *   (`validate` reverts below it); 0 disables the check. Default: 0 on localhost, 10800 on Sepolia.
 * - `CRISP_OUTPUT_PIPELINE_BUDGET`: seconds the compute window must cover on top of that, for the compute side after the root
 *   is on L1. Default: 0 on localhost, 3600 on Sepolia.
 * - `CRISP_ALLOW_MOCK_DOCUMENTS` (`zkpassport` only): whether rounds may accept ZKPassport mock documents. Default: true on
 *   localhost and Sepolia. The contract refuses true on mainnet.
 * - `CRISP_E3_PARAM_SET` (`zkpassport` only): the Interfold param set the program serves (default 4, insecure-64; secure-8192
 *   is 3). The program pins `keccak256` of what Interfold's `paramSetRegistry` holds for it, and `validate` refuses any other
 *   set. `CRISP_E3_PARAMS_HASH` pins that hash directly instead.
 * - `CRISP_AZTEC_KIND`: `zkpassport` (default, `CRISPAztecProgram`) or `votes` (`CRISPAztecVotesProgram`, token-weighted).
 * - `CRISP_AZTEC_L2_ADDRESS`: Aztec address of the deployed `crisp_aztec` (or `crisp_aztec_votes`) contract; set once on the program.
 * - `CRISP_INITIAL_OWNER`: owner of the program (default: deployer). Required on Sepolia when governance owns Interfold.
 * - `CRISP_RENOUNCE_OWNERSHIP`: `true` renounces ownership once Interfold is bound and the L2 program is set, after which
 *   nobody can change either (default: false; on mainnet use `pnpm wire:renounce`).
 * - `REDEPLOY=true`: deploy a new program even if one is recorded for this network.
 *
 * `--network mainnet` never selects an address from the CRISP deploy record (it only uses it to refuse a recorded mock) and never falls back to a mock: every address below is required, so
 * a mock verifier cannot be picked by name. It needs `INTERFOLD_ADDRESS`, `OPENVM_RECEIPT_VERIFIER`, `OPENVM_IMAGE_ID` (must
 * equal `imageId()` of that verifier, which pins the compute guest), `DATA_AVAILABILITY_VERIFIER`, `AZTEC_INBOX`, `AZTEC_OUTBOX`,
 * `AZTEC_ROLLUP_VERSION`, `CRISP_E3_PARAM_SET`, `MIN_VOTING_DURATION`, `CRISP_REMOTE_FINALITY_WINDOW`,
 * `CRISP_OUTPUT_PIPELINE_BUDGET` (all three non-zero) and `CRISP_INITIAL_OWNER`. Mock documents are always off. It refuses
 * `CRISP_AZTEC_KIND=votes` (the token-weighted program is not deployed on mainnet) and checks the inputs against live state before
 * sending anything (`crossCheckMainnet`): the Interfold and its owner, the Inbox, Outbox and rollup version against the Aztec registry's
 * canonical rollup, and the OpenVM verifier, image id and data-availability verifier against the live `CRISPProgram`.
 *
 * On mainnet the script is a dry run (every check, plus a gas estimate of the deployment) unless `CRISP_SEND=true` and
 * `CRISP_CONFIRM_CHAIN_ID=1` are set, and it only deploys: it never registers, binds, sets the L2 address or renounces, whoever
 * the deployer is. It prints the remaining steps (`pnpm wire:set-l2`, `pnpm governance:register-calldata`, `pnpm wire:bind`,
 * `pnpm wire:renounce`). `--network mainnetFork` runs the same code against an anvil fork (`tests/mainnet-fork.test.ts`) and
 * records nothing.
 *
 * The L2 contract takes this program's address as an immutable and this program takes the L2 address afterwards, so
 * the intended order is: run this script, deploy `crisp_aztec` with the printed L1 address, run this script again with
 * `CRISP_AZTEC_L2_ADDRESS` (not on mainnet: `pnpm wire:set-l2`). A rerun reuses the recorded program.
 */
export async function deploy(): Promise<void> {
  const { ethers, chain, chainId, signer: deployer, signerAddress: deployerAddress } = await connect()
  const mainnet = isMainnetRules(chain)

  const bridge: AztecBridge = mainnet
    ? {
        inbox: ethers.getAddress(required('AZTEC_INBOX')),
        outbox: ethers.getAddress(required('AZTEC_OUTBOX')),
        rollupVersion: BigInt(required('AZTEC_ROLLUP_VERSION')),
      }
    : chain === 'sepolia'
      ? SEPOLIA_AZTEC
      : await localAztecBridge(process.env.AZTEC_NODE_URL ?? 'http://localhost:8080')

  const interfoldAddress = mainnet
    ? ethers.getAddress(required('INTERFOLD_ADDRESS'))
    : (process.env.INTERFOLD_ADDRESS ?? (await recordedContract(ethers, chain, ['Interfold'], 'Interfold')))
  const verifier = mainnet
    ? ethers.getAddress(required('OPENVM_RECEIPT_VERIFIER'))
    : (process.env.OPENVM_RECEIPT_VERIFIER ??
      (await recordedContract(ethers, chain, ['OpenVmReceiptVerifier', 'MockOpenVmReceiptVerifier'], 'OpenVM receipt verifier')))
  const dataAvailability = mainnet
    ? ethers.getAddress(required('DATA_AVAILABILITY_VERIFIER'))
    : (process.env.DATA_AVAILABILITY_VERIFIER ??
      (await recordedContract(
        ethers,
        chain,
        ['MockCrispDataAvailabilityVerifier', 'AvailVectorXDataAvailabilityVerifier'],
        'data-availability verifier',
      )))
  if (mainnet) {
    // A mock recorded for any network is a mock: refuse its address even when given explicitly.
    for (const [name, address] of [
      ['MockOpenVmReceiptVerifier', verifier],
      ['MockCrispDataAvailabilityVerifier', dataAvailability],
    ]) {
      const record = readCrispDeployment('mainnet', name) ?? readCrispDeployment('sepolia', name)
      if (record && record.address.toLowerCase() === address.toLowerCase())
        throw new Error(`${address} is ${name}, never use it on mainnet`)
    }
    for (const [what, address] of [
      ['OpenVM receipt verifier', verifier],
      ['data-availability verifier', dataAvailability],
    ]) {
      if ((await ethers.provider.getCode(address)) === '0x') throw new Error(`The ${what} ${address} has no code on mainnet`)
    }
  }

  // A local network runs rounds that last minutes, so the timing checks are off there unless asked for.
  const duration = (name: string, sepolia: bigint): bigint =>
    process.env[name] ? BigInt(process.env[name]!) : mainnet ? BigInt(required(name)) : chain === 'sepolia' ? sepolia : 0n
  const minVotingDuration = duration('MIN_VOTING_DURATION', MIN_VOTING_DURATION)
  if (chain !== 'localhost' && minVotingDuration < MIN_VOTING_DURATION) {
    throw new Error('MIN_VOTING_DURATION below one hour is only for the local network')
  }
  const remoteFinalityWindow = duration('CRISP_REMOTE_FINALITY_WINDOW', SEPOLIA_REMOTE_FINALITY_WINDOW)
  const outputPipelineBudget = duration('CRISP_OUTPUT_PIPELINE_BUDGET', SEPOLIA_OUTPUT_PIPELINE_BUDGET)
  if (mainnet && (remoteFinalityWindow === 0n || outputPipelineBudget === 0n)) {
    throw new Error('CRISP_REMOTE_FINALITY_WINDOW and CRISP_OUTPUT_PIPELINE_BUDGET must be non-zero on mainnet')
  }
  const initialOwner = mainnet
    ? ethers.getAddress(required('CRISP_INITIAL_OWNER'))
    : process.env.CRISP_INITIAL_OWNER
      ? ethers.getAddress(process.env.CRISP_INITIAL_OWNER)
      : deployerAddress

  const receiptVerifier = new ethers.Contract(verifier, ['function imageId() view returns (bytes32)'], deployer)
  const imageId: string = await receiptVerifier.imageId()
  if (mainnet && imageId.toLowerCase() !== required('OPENVM_IMAGE_ID').toLowerCase()) {
    throw new Error(`The OpenVM verifier accepts image id ${imageId}, not the pinned OPENVM_IMAGE_ID`)
  }

  const kind = process.env.CRISP_AZTEC_KIND ?? 'zkpassport'
  if (kind !== 'zkpassport' && kind !== 'votes') throw new Error(`CRISP_AZTEC_KIND must be zkpassport or votes, got ${kind}`)
  if (mainnet && kind === 'votes') throw new Error('CRISPAztecVotesProgram is not deployed on mainnet (CRISP_AZTEC_KIND=votes)')
  if (mainnet) {
    const passed = await crossCheckMainnet(ethers.provider, (address, abi) => new ethers.Contract(address, abi, ethers.provider), {
      interfold: interfoldAddress,
      verifier,
      imageId,
      dataAvailability,
      bridge,
    })
    console.log(`Mainnet cross-checks passed:\n  ${passed.join('\n  ')}`)
  }
  const contractName = kind === 'votes' ? 'CRISPAztecVotesProgram' : 'CRISPAztecProgram'

  const interfold = new ethers.Contract(interfoldAddress, interfoldAbi, deployer)
  const allowMockDocuments = mainnet ? false : process.env.CRISP_ALLOW_MOCK_DOCUMENTS !== 'false'
  let expectedParamsHash = ''
  if (kind === 'zkpassport') {
    const paramSet = process.env.CRISP_E3_PARAM_SET ? Number(process.env.CRISP_E3_PARAM_SET) : mainnet ? undefined : INSECURE_64_PARAM_SET
    if (mainnet && paramSet !== SECURE_8192_PARAM_SET) {
      throw new Error(`CRISP_E3_PARAM_SET must be ${SECURE_8192_PARAM_SET} (secure-8192) on mainnet, got ${paramSet}`)
    }
    const encoded: string = await interfold.paramSetRegistry(paramSet!)
    if (encoded === '0x') throw new Error(`Interfold ${interfoldAddress} has no parameters registered for param set ${paramSet}`)
    const registered = ethers.keccak256(encoded)
    const given = process.env.CRISP_E3_PARAMS_HASH
    // On mainnet a given hash is only a cross-check of what Interfold holds for secure-8192, never a way to pin another set.
    if (given && mainnet && given.toLowerCase() !== registered.toLowerCase()) {
      throw new Error(`CRISP_E3_PARAMS_HASH ${given} is not the hash ${registered} Interfold holds for param set ${paramSet}`)
    }
    expectedParamsHash = given ?? registered
  }

  const recorded = readDeployment(chain, contractName)
  let programAddress: string
  if (recorded && process.env.REDEPLOY !== 'true' && (await ethers.provider.getCode(recorded.address)) !== '0x') {
    programAddress = recorded.address
    console.log(`Reusing ${contractName} ${programAddress}`)
    // A recorded program keeps the immutables it was deployed with: refuse to wire or report it as the requested configuration
    // when they differ (redeploy with REDEPLOY=true instead).
    const reused = new ethers.Contract(
      programAddress,
      [
        'function openVmVerifier() view returns (address)',
        'function imageId() view returns (bytes32)',
        'function dataAvailabilityVerifier() view returns (address)',
        'function minVotingDuration() view returns (uint256)',
        'function remoteFinalityWindow() view returns (uint256)',
        'function outputPipelineBudget() view returns (uint256)',
        'function allowMockDocuments() view returns (bool)',
        'function expectedParamsHash() view returns (bytes32)',
        'function inbox() view returns (address)',
        'function outbox() view returns (address)',
        'function rollupVersion() view returns (uint256)',
        'function interfold() view returns (address)',
      ],
      deployer,
    )
    const mismatches: string[] = []
    // A program deployed before a getter existed reverts on it: report that as a mismatch instead of a bare call exception.
    // Any other failure (a timeout, a rate limit) says nothing about the program and is not reported as one.
    const read = async (getter: string): Promise<unknown> => {
      try {
        return await reused[getter]()
      } catch (error) {
        // Through hardhat-ethers a reverting `eth_call` surfaces as the provider's error (code 3, 'execution reverted'),
        // not as ethers' CALL_EXCEPTION.
        const reverted = (error as { code?: unknown }).code === 3 || /revert/i.test(error instanceof Error ? error.message : String(error))
        if (reverted || ethers.isError(error, 'CALL_EXCEPTION') || ethers.isError(error, 'BAD_DATA')) {
          return 'getter missing: deployed from an older contract'
        }
        throw error
      }
    }
    const differs = async (getter: string, requested: unknown) => {
      const onChain = await read(getter)
      if (String(onChain).toLowerCase() !== String(requested).toLowerCase())
        mismatches.push(`${getter}: on-chain ${onChain}, requested ${requested}`)
    }
    await differs('openVmVerifier', verifier)
    await differs('imageId', imageId)
    await differs('dataAvailabilityVerifier', dataAvailability)
    await differs('minVotingDuration', minVotingDuration)
    await differs('remoteFinalityWindow', remoteFinalityWindow)
    await differs('outputPipelineBudget', outputPipelineBudget)
    await differs('inbox', bridge.inbox)
    await differs('outbox', bridge.outbox)
    await differs('rollupVersion', bridge.rollupVersion)
    if (kind === 'zkpassport') {
      await differs('allowMockDocuments', allowMockDocuments)
      await differs('expectedParamsHash', expectedParamsHash)
    }
    // Unbound is fine (the wiring below binds it); bound to another Interfold is not.
    const bound = String(await read('interfold'))
    if (bound !== ethers.ZeroAddress && bound.toLowerCase() !== interfoldAddress.toLowerCase()) {
      mismatches.push(`interfold: on-chain ${bound}, requested ${interfoldAddress}`)
    }
    if (mismatches.length > 0) {
      throw new Error(
        `The recorded ${contractName} ${programAddress} was deployed with other settings (set REDEPLOY=true to deploy a new one):\n  ${mismatches.join('\n  ')}`,
      )
    }
  } else {
    const common = [
      initialOwner,
      verifier,
      imageId,
      dataAvailability,
      minVotingDuration,
      remoteFinalityWindow,
      outputPipelineBudget,
      bridge.inbox,
      bridge.outbox,
      bridge.rollupVersion,
    ]
    const args = kind === 'zkpassport' ? [...common, allowMockDocuments, expectedParamsHash] : common
    if (mainnet && !sendEnabled(chainId)) {
      const factory = await ethers.getContractFactory(contractName, deployer)
      const gas = await deployer.estimateGas(await factory.getDeployTransaction(...args))
      console.log(`Deploying ${contractName} from ${deployerAddress} simulates fine (${gas} gas).\n${DRY_RUN_HINT}`)
      return
    }
    const program = await ethers.deployContract(contractName, args, deployer)
    await program.waitForDeployment()
    programAddress = await program.getAddress()
    const receipt = await program.deploymentTransaction()!.wait()
    if (chain !== 'mainnetFork') {
      storeDeployment(chain, contractName, {
        address: programAddress,
        blockNumber: receipt!.blockNumber,
        constructorArgs: {
          initialOwner,
          openVmVerifier: verifier,
          imageId,
          dataAvailabilityVerifier: dataAvailability,
          minVotingDuration: minVotingDuration.toString(),
          remoteFinalityWindow: remoteFinalityWindow.toString(),
          outputPipelineBudget: outputPipelineBudget.toString(),
          inbox: bridge.inbox,
          outbox: bridge.outbox,
          rollupVersion: bridge.rollupVersion.toString(),
          ...(kind === 'zkpassport' ? { allowMockDocuments, expectedParamsHash } : {}),
        },
      })
    }
  }
  const program = await ethers.getContractAt(contractName, programAddress, deployer)

  if (mainnet) {
    // The program is deployed and nothing else is attempted: the DAO registers it, so the wiring is its own commands, in order.
    console.log(`
      ${contractName} deployed (${chain}): ${programAddress}
      Owner: ${await program.owner()}; Interfold: ${interfoldAddress}; OpenVM verifier ${verifier} (image id ${imageId})
      Data availability verifier: ${dataAvailability}
      Aztec Inbox ${bridge.inbox}, Outbox ${bridge.outbox}, rollup version ${bridge.rollupVersion}
      Timing: min voting ${minVotingDuration}s, finality ${remoteFinalityWindow}s, output budget ${outputPipelineBudget}s
      Pinned params hash: ${expectedParamsHash}; mock documents: ${allowMockDocuments}
      L2 program: ${await program.l2Program()}
      CRISP_AZTEC_L1_PROGRAM=${programAddress}

      Next, in order (CRISP_AZTEC_L1_PROGRAM set, as the owner's key):
        1. Deploy crisp_aztec on Aztec mainnet with this L1 address (pnpm deploy:aztec-mainnet in extensions/aztec/e2e).
        2. CRISP_AZTEC_L2_ADDRESS=<Aztec deploy output> pnpm wire:set-l2
        3. pnpm governance:register-calldata, and give the Safe file to the Interfold foundation for the DAO to execute.
        4. pnpm wire:bind, once the DAO has executed it.
        5. pnpm wire:renounce.
      Each command is a dry run until CRISP_SEND=true and CRISP_CONFIRM_CHAIN_ID=1 are set.
    `)
    return
  }

  // Register with Interfold and bind, as the CRISP deploy does for CRISPProgram. Governance-owned Interfolds
  // (Sepolia) need the same two calls from their owner.
  const owner = await program.owner()
  let wired = (await interfold.e3Programs(programAddress)) && (await program.interfold()) !== ethers.ZeroAddress
  if (!wired) {
    const interfoldOwner = await interfold.owner()
    if (interfoldOwner.toLowerCase() === deployerAddress.toLowerCase() && owner.toLowerCase() === deployerAddress.toLowerCase()) {
      if (!(await interfold.e3Programs(programAddress))) await (await interfold.registerE3Program(programAddress)).wait()
      if ((await program.interfold()) === ethers.ZeroAddress) await (await program.bindInterfold(interfoldAddress)).wait()
      wired = true
    } else {
      console.log(
        `Interfold registration is incomplete: Interfold owner ${interfoldOwner} must call registerE3Program(${programAddress}), ` +
          `then program owner ${owner} must call bindInterfold(${interfoldAddress}).`,
      )
    }
  }
  if (wired && (await interfold.getCiphertextVerifier(ethers.id('fhe.rs:BFV'))) === ethers.ZeroAddress) {
    console.log('Interfold has no ciphertext verifier for fhe.rs:BFV yet; the CRISP deploy sets it.')
  }

  const l2 = process.env.CRISP_AZTEC_L2_ADDRESS
  if (l2 && (await program.l2Program()) === ethers.ZeroHash) {
    if (owner.toLowerCase() !== deployerAddress.toLowerCase()) {
      console.log(`The program owner ${owner} must call setL2Program(${l2}).`)
    } else {
      await (await program.setL2Program(l2)).wait()
    }
  }

  // The owner can do nothing once both one-time calls are made; leave no key that could.
  const renounce = process.env.CRISP_RENOUNCE_OWNERSHIP === 'true'
  if (renounce && (await program.interfold()) !== ethers.ZeroAddress && (await program.l2Program()) !== ethers.ZeroHash) {
    if ((await program.owner()).toLowerCase() === deployerAddress.toLowerCase()) {
      await (await program.renounceOwnership()).wait()
      console.log('Ownership renounced.')
    } else if ((await program.owner()) !== ethers.ZeroAddress) {
      console.log(`The program owner ${await program.owner()} should call renounceOwnership() now that the program is wired.`)
    }
  }

  console.log(`
      ${contractName} deployment (${chain}):
      ----------------------------------------------------------------------
      ${contractName}: ${programAddress}
      Interfold: ${interfoldAddress}
      OpenVM receipt verifier: ${verifier} (image id ${imageId})
      Data availability verifier: ${dataAvailability}
      Aztec Inbox: ${bridge.inbox}
      Aztec Outbox: ${bridge.outbox}
      Rollup version: ${bridge.rollupVersion}
      Timing: min voting ${minVotingDuration}s, finality ${remoteFinalityWindow}s, output budget ${outputPipelineBudget}s
      ${kind === 'zkpassport' ? `Mock documents: ${allowMockDocuments}; pinned params hash: ${expectedParamsHash}` : ''}
      L2 program: ${await program.l2Program()}
      CRISP_AZTEC_L1_PROGRAM=${programAddress}
  `)
}

deploy().catch((err) => {
  console.error(err)
  process.exit(1)
})
