// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { getAddress, Interface } from 'ethers'

const interfoldInterface = new Interface(['function registerE3Program(address e3Program)'])
// Same wrapper as `packages/crisp-contracts/deploy/create-governance-builder.ts`: the Safe calls the Aragon Admin plugin, which
// makes the DAO (the Interfold owner) execute the actions.
const adminPluginInterface = new Interface([
  'function executeProposal(bytes metadata,tuple(address to,uint256 value,bytes data)[] actions,uint256 allowFailureMap)',
])

export interface RegisterProgramInput {
  chainId: bigint
  interfold: string
  program: string
  adminPlugin: string
  proposerSafe: string
  /** Aragon proposal metadata; `0x` as in the other CRISP proposals. */
  metadata?: string
  /** Lines of context for the human reader (program owner, L2 address, ...). */
  programFacts?: string[]
}

export interface RegisterProgramProposal {
  /** What the proposer Safe sends: `to`, `value`, `data`. */
  tx: { to: string; value: string; data: string }
  /** The action the DAO executes: `Interfold.registerE3Program(program)`. */
  action: { to: string; value: string; data: string }
  /** Import into the Safe Transaction Builder. */
  safeBuilder: object
  /** Plain-text decoded proposal for the Interfold foundation. */
  summary: string
}

/** Encodes `Interfold.registerE3Program(program)` behind the Aragon Admin plugin, and checks that the result decodes back to the input. */
export function buildRegisterProgramProposal(input: RegisterProgramInput): RegisterProgramProposal {
  const interfold = getAddress(input.interfold)
  const program = getAddress(input.program)
  const adminPlugin = getAddress(input.adminPlugin)
  const proposerSafe = getAddress(input.proposerSafe)
  const metadata = input.metadata ?? '0x'

  const action = { to: interfold, value: '0', data: interfoldInterface.encodeFunctionData('registerE3Program', [program]) }
  const tx = {
    to: adminPlugin,
    value: '0',
    data: adminPluginInterface.encodeFunctionData('executeProposal', [
      metadata,
      [{ to: action.to, value: BigInt(action.value), data: action.data }],
      0n,
    ]),
  }

  // Decode what will be signed, not what was meant to be.
  const outer = adminPluginInterface.parseTransaction({ data: tx.data })
  const [decodedMetadata, decodedActions, allowFailureMap] = outer!.args
  const inner = interfoldInterface.parseTransaction({ data: decodedActions[0].data })
  if (
    outer!.name !== 'executeProposal' ||
    decodedMetadata !== metadata ||
    decodedActions.length !== 1 ||
    getAddress(decodedActions[0].to) !== interfold ||
    decodedActions[0].value !== 0n ||
    allowFailureMap !== 0n ||
    inner!.name !== 'registerE3Program' ||
    getAddress(inner!.args[0]) !== program
  ) {
    throw new Error('The encoded proposal does not decode to the requested action')
  }

  const description = `Register the CRISP Aztec program ${program} with the Interfold ${interfold} (registerE3Program).`
  const safeBuilder = {
    version: '1.0',
    chainId: input.chainId.toString(),
    createdAt: Date.now(),
    meta: {
      name: `crisp-aztec register program (chain ${input.chainId})`,
      description,
      txBuilderVersion: '1.18.0',
      createdFromSafeAddress: proposerSafe,
    },
    transactions: [{ ...tx, operation: 0, contractMethod: null, contractInputsValues: null }],
  }

  const summary = [
    `Proposal: ${description}`,
    '',
    `Chain id: ${input.chainId}`,
    `Proposer Safe (sender): ${proposerSafe}`,
    `Call: Safe -> Aragon Admin plugin ${adminPlugin}.executeProposal(metadata, actions, allowFailureMap)`,
    `  metadata: ${metadata}`,
    '  allowFailureMap: 0 (the action must succeed)',
    '  actions[0]:',
    `    to: ${interfold} (Interfold)`,
    '    value: 0',
    `    call: registerE3Program(${program})`,
    `    data: ${action.data}`,
    '',
    'Raw Safe transaction:',
    `  to: ${tx.to}`,
    `  value: ${tx.value}`,
    `  data: ${tx.data}`,
    '',
    ...(input.programFacts && input.programFacts.length > 0 ? ['Program:', ...input.programFacts.map((line) => `  ${line}`), ''] : []),
    'After execution the program owner calls bindInterfold and renounces ownership.',
  ].join('\n')

  return { tx, action, safeBuilder, summary }
}
