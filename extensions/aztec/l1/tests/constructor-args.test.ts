// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { expect } from 'chai'
import { ParamType } from 'ethers'
import { constructorInputNames } from '../deploy/constructor-args'

describe('constructor input names', function () {
  const inputs = (...types: string[]) => types.map((type) => ParamType.from(type))

  it('flattens a struct into its field names and drops a leading underscore', function () {
    expect(constructorInputNames(inputs('address _owner', 'tuple(address inbox, uint256 rollupVersion) _aztec'))).to.deep.equal([
      'owner',
      'inbox',
      'rollupVersion',
    ])
  })

  it('refuses two inputs of one name, also across a struct', function () {
    expect(() => constructorInputNames(inputs('address inbox', 'tuple(address inbox) _aztec'))).to.throw('two inputs named inbox')
    expect(() => constructorInputNames(inputs('address _vectorx', 'bytes32 vectorx'))).to.throw('two inputs named vectorx')
  })
})
