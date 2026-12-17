// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { ParamType } from 'ethers'

/**
 * The constructor inputs of a compiled program as a name -> value map, in constructor order (a leading `_` is dropped:
 * `_inbox` is `inbox`, the name of the matching getter). Throws for an input `settings` has no value for, so a new
 * constructor parameter cannot be deployed, recorded or compared with a value that was never given.
 */
export function namedConstructorArgs(inputs: readonly ParamType[], settings: Record<string, unknown>): Record<string, unknown> {
  const args: Record<string, unknown> = {}
  for (const input of inputs) {
    const name = input.name.replace(/^_/, '')
    if (settings[name] === undefined) throw new Error(`The deploy script has no value for the constructor input ${input.name}`)
    args[name] = settings[name]
  }
  return args
}
