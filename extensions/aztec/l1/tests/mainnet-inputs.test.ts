// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The reviewed-input rules of the mainnet deploy tooling, without a chain: `mainnet` refuses any other value, `mainnetFork` prints it.

import { expect } from 'chai'
import { assertReviewedInputs, compareWithReviewed, MAINNET_INPUTS, overriddenInputs, unpinnedInputs } from '../deploy/mainnet'

describe('Reviewed mainnet inputs', function () {
  // The availability guest's verifier and image id are not pinned yet (empty in the file); `reviewed` is the file with them pinned.
  const unpinned = { ...MAINNET_INPUTS }
  const reviewed: Record<string, string> = {
    ...MAINNET_INPUTS,
    OPENVM_AVAIL_RECEIPT_VERIFIER: '0x00000000000000000000000000000000000000b2',
    OPENVM_AVAIL_IMAGE_ID: `0x${'b2'.repeat(32)}`,
  }
  const assertPinned = (chain: string, env: Record<string, string | undefined>, log?: (line: string) => void) =>
    assertReviewedInputs(chain, env, log, reviewed)

  it('accepts exactly the reviewed values, whatever their case', function () {
    const lines: string[] = []
    assertPinned('mainnet', reviewed, (line) => lines.push(line))
    assertPinned('mainnet', { ...reviewed, OPENVM_IMAGE_ID: reviewed.OPENVM_IMAGE_ID.toUpperCase().replace('0X', '0x') })
    expect(lines).to.deep.equal([])
  })

  it('refuses mainnet while the availability verifier and image id are not pinned', function () {
    expect(unpinnedInputs(unpinned)).to.deep.equal(['OPENVM_AVAIL_RECEIPT_VERIFIER', 'OPENVM_AVAIL_IMAGE_ID'])
    expect(() => assertReviewedInputs('mainnet', unpinned)).to.throw(
      'no reviewed value for OPENVM_AVAIL_RECEIPT_VERIFIER, OPENVM_AVAIL_IMAGE_ID',
    )
    // The fork may rehearse with stand-ins, printed as overrides.
    const lines: string[] = []
    assertReviewedInputs('mainnetFork', { ...unpinned, OPENVM_AVAIL_RECEIPT_VERIFIER: reviewed.OPENVM_AVAIL_RECEIPT_VERIFIER }, (line) =>
      lines.push(line),
    )
    expect(lines.join('\n')).to.contain('OPENVM_AVAIL_RECEIPT_VERIFIER=')
  })

  for (const name of [
    'OPENVM_RECEIPT_VERIFIER',
    'OPENVM_IMAGE_ID',
    'MIN_VOTING_DURATION',
    'CRISP_REMOTE_FINALITY_WINDOW',
    'DATA_AVAILABILITY_VERIFIER',
    'OPENVM_AVAIL_RECEIPT_VERIFIER',
    'OPENVM_AVAIL_IMAGE_ID',
    'AVAIL_BRIDGE',
    'AVAIL_VECTORX',
  ]) {
    it(`refuses a changed ${name} on mainnet`, function () {
      expect(() => assertPinned('mainnet', { ...reviewed, [name]: '1' })).to.throw(`${name}=1 (reviewed: ${reviewed[name]})`)
    })
  }

  it('refuses an unset input on mainnet', function () {
    const { OPENVM_IMAGE_ID: _unset, ...env } = reviewed
    expect(() => assertPinned('mainnet', env)).to.throw('OPENVM_IMAGE_ID=<unset>')
  })

  it('prints a changed input on the fork and carries on', function () {
    const lines: string[] = []
    assertPinned('mainnetFork', { ...reviewed, CRISP_OUTPUT_PIPELINE_BUDGET: '1' }, (line) => lines.push(line))
    expect(lines.join('\n')).to.contain(`CRISP_OUTPUT_PIPELINE_BUDGET=1 (reviewed: ${reviewed.CRISP_OUTPUT_PIPELINE_BUDGET})`)
    expect(overriddenInputs({ ...reviewed, CRISP_OUTPUT_PIPELINE_BUDGET: '1' }, reviewed)).to.have.length(1)
  })

  it('compares a program with the reviewed values', function () {
    const program = {
      openVmVerifier: reviewed.OPENVM_RECEIPT_VERIFIER,
      imageId: reviewed.OPENVM_IMAGE_ID,
      dataAvailabilityVerifier: reviewed.DATA_AVAILABILITY_VERIFIER,
      availReceiptVerifier: reviewed.OPENVM_AVAIL_RECEIPT_VERIFIER,
      availImageId: reviewed.OPENVM_AVAIL_IMAGE_ID,
      availBridge: reviewed.AVAIL_BRIDGE,
      vectorx: reviewed.AVAIL_VECTORX,
      minVotingDuration: 3600n,
      remoteFinalityWindow: 10800n,
      outputPipelineBudget: 3600n,
      inbox: reviewed.AZTEC_INBOX,
      outbox: reviewed.AZTEC_OUTBOX,
      rollupVersion: 2070860440n,
    }
    expect(compareWithReviewed(program, reviewed).mismatches).to.deep.equal([])
    const other = compareWithReviewed({ ...program, remoteFinalityWindow: 1n, imageId: `0x${'11'.repeat(32)}` }, reviewed)
    expect(other.mismatches).to.have.length(2)
    expect(other.mismatches.join('\n')).to.contain('remoteFinalityWindow: 1, reviewed CRISP_REMOTE_FINALITY_WINDOW')
    // A program built with an availability verifier does not match a file that pins none.
    expect(compareWithReviewed(program, unpinned).mismatches.join('\n')).to.contain('OPENVM_AVAIL_IMAGE_ID is not pinned yet')
  })
})
