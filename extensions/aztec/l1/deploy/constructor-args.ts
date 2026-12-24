// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { ParamType } from 'ethers'

/** `_inbox` and `verifier_` are `inbox` and `verifier`: the name of the matching getter, whichever side the underscore is on. */
const bare = (name: string) => name.replace(/^_|_$/g, '')

/**
 * The names a constructor's inputs go by, in constructor order: a leading `_` is dropped (`_inbox` is `inbox`, the name of the
 * matching getter), and a struct input stands for its fields (`_aztec` is `inbox`, `outbox`, `rollupVersion`, each named like its
 * getter), so grouping inputs in a struct changes nothing for the name -> getter rule.
 */
export function constructorInputNames(inputs: readonly ParamType[]): string[] {
  const names = inputs.flatMap((input) => (input.components ? constructorInputNames(input.components) : [bare(input.name)]))
  const duplicate = names.find((name, i) => names.indexOf(name) !== i)
  // Two inputs of one name would share a getter and one value in the name -> value map.
  if (duplicate !== undefined) throw new Error(`The constructor has two inputs named ${duplicate}`)
  return names
}

/**
 * The constructor inputs of a compiled program as a name -> value map, in constructor order (see {@link constructorInputNames}).
 * Throws for an input `settings` has no value for, so a new constructor parameter cannot be deployed, recorded or compared with a
 * value that was never given.
 *
 * Contract rule that follows: every constructor input (other than `_initialOwner`) needs a getter of the same name. The rerun
 * comparison in `deploy.ts` and the program facts of `register-calldata.ts` call it, and fail loudly when it is missing.
 */
export function namedConstructorArgs(inputs: readonly ParamType[], settings: Record<string, unknown>): Record<string, unknown> {
  const args: Record<string, unknown> = {}
  for (const name of constructorInputNames(inputs)) {
    if (settings[name] === undefined) throw new Error(`The deploy script has no value for the constructor input ${name}`)
    args[name] = settings[name]
  }
  return args
}

/** The positional arguments `deployContract` takes for `inputs`: a struct input becomes the array of its fields' values. */
export function positionalConstructorArgs(inputs: readonly ParamType[], named: Record<string, unknown>): unknown[] {
  return inputs.map((input) => (input.components ? positionalConstructorArgs(input.components, named) : named[bare(input.name)]))
}

/**
 * The constructor arguments of a recorded deployment (its `constructorArgs` by name), in the order of the compiled constructor, as
 * Etherscan verification needs them. Throws for an input the record has no value for (a record of an older constructor).
 */
export function recordedConstructorArgs(inputs: readonly ParamType[], recorded: Record<string, unknown>): unknown[] {
  return positionalConstructorArgs(inputs, namedConstructorArgs(inputs, recorded))
}

/** What every program constructor takes, by the names of the getters: the one place the argument order of the tests and scripts lives. */
export interface ProgramSettings {
  initialOwner: string
  openVmVerifier: string
  imageId: string
  dataAvailabilityVerifier: string
  minVotingDuration: bigint
  remoteFinalityWindow: bigint
  outputPipelineBudget: bigint
  availReceiptVerifier: string
  availImageId: string
  availBridge: string
  vectorx: string
  inbox: string
  outbox: string
  rollupVersion: bigint
}

/** What `CRISPAztecListProgram` adds, the pinned parameter hash, and `CRISPAztecProgram`, which also takes the mock-document switch. */
export interface PinnedSettings {
  allowMockDocuments?: boolean
  expectedParamsHash: string
}

/** The positional constructor arguments of `CRISPAztecVotesProgram`, or of a program that pins its parameter set when `pinned` is given. */
export function programArgs(s: ProgramSettings, pinned?: PinnedSettings): unknown[] {
  return [
    s.initialOwner,
    s.openVmVerifier,
    s.imageId,
    s.dataAvailabilityVerifier,
    s.minVotingDuration,
    s.remoteFinalityWindow,
    s.outputPipelineBudget,
    [s.availReceiptVerifier, s.availImageId, s.availBridge, s.vectorx],
    [s.inbox, s.outbox, s.rollupVersion],
    ...(pinned?.allowMockDocuments === undefined ? [] : [pinned.allowMockDocuments]),
    ...(pinned ? [pinned.expectedParamsHash] : []),
  ]
}
