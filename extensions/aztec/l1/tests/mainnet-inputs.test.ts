// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The reviewed-input rules of the mainnet deploy tooling, without a chain: `mainnet` refuses any other value, `mainnetFork` prints it.

import { expect } from 'chai'
import { assertReviewedInputs, compareWithReviewed, MAINNET_INPUTS, overriddenInputs } from '../deploy/mainnet'

describe('Reviewed mainnet inputs', function () {
  const reviewed = { ...MAINNET_INPUTS }

  it('accepts exactly the reviewed values, whatever their case', function () {
    const lines: string[] = []
    assertReviewedInputs('mainnet', reviewed, (line) => lines.push(line))
    assertReviewedInputs('mainnet', { ...reviewed, OPENVM_IMAGE_ID: reviewed.OPENVM_IMAGE_ID.toUpperCase().replace('0X', '0x') })
    expect(lines).to.deep.equal([])
  })

  for (const name of [
    'OPENVM_RECEIPT_VERIFIER',
    'OPENVM_IMAGE_ID',
    'MIN_VOTING_DURATION',
    'CRISP_REMOTE_FINALITY_WINDOW',
    'DATA_AVAILABILITY_VERIFIER',
    'AVAIL_BRIDGE',
    'AVAIL_VECTORX',
  ]) {
    it(`refuses a changed ${name} on mainnet`, function () {
      expect(() => assertReviewedInputs('mainnet', { ...reviewed, [name]: '1' })).to.throw(`${name}=1 (reviewed: ${reviewed[name]})`)
    })
  }

  it('refuses an unset input on mainnet', function () {
    const { OPENVM_IMAGE_ID: _unset, ...env } = reviewed
    expect(() => assertReviewedInputs('mainnet', env)).to.throw('OPENVM_IMAGE_ID=<unset>')
  })

  it('prints a changed input on the fork and carries on', function () {
    const lines: string[] = []
    assertReviewedInputs('mainnetFork', { ...reviewed, CRISP_OUTPUT_PIPELINE_BUDGET: '1' }, (line) => lines.push(line))
    expect(lines.join('\n')).to.contain(`CRISP_OUTPUT_PIPELINE_BUDGET=1 (reviewed: ${reviewed.CRISP_OUTPUT_PIPELINE_BUDGET})`)
    expect(overriddenInputs({ ...reviewed, CRISP_OUTPUT_PIPELINE_BUDGET: '1' })).to.have.length(1)
  })

  it('compares a program with the reviewed values', function () {
    const program = {
      openVmVerifier: reviewed.OPENVM_RECEIPT_VERIFIER,
      imageId: reviewed.OPENVM_IMAGE_ID,
      dataAvailabilityVerifier: reviewed.DATA_AVAILABILITY_VERIFIER,
      availBridge: reviewed.AVAIL_BRIDGE,
      vectorx: reviewed.AVAIL_VECTORX,
      minVotingDuration: 3600n,
      remoteFinalityWindow: 10800n,
      outputPipelineBudget: 3600n,
      inbox: reviewed.AZTEC_INBOX,
      outbox: reviewed.AZTEC_OUTBOX,
      rollupVersion: 2070860440n,
    }
    expect(compareWithReviewed(program).mismatches).to.deep.equal([])
    const other = compareWithReviewed({ ...program, remoteFinalityWindow: 1n, imageId: `0x${'11'.repeat(32)}` })
    expect(other.mismatches).to.have.length(2)
    expect(other.mismatches.join('\n')).to.contain('remoteFinalityWindow: 1, reviewed CRISP_REMOTE_FINALITY_WINDOW')
  })
})
