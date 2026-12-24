// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Deploy `CrispAztecVotes` on a live Aztec network, for a `CRISPAztecVotesProgram` already on L1; with `CRISP_AZTEC_KIND=list`
// (`pnpm deploy:list`), `CrispAztecList` for a `CRISPAztecListProgram`; with `CRISP_AZTEC_KIND=gated` (`pnpm deploy:gated`),
// `CrispAztecGated` for a `CRISPAztecGatedProgram`, and the ID gate and the voter-list gate its rounds can name.
//
//   CRISP_AZTEC_L1_PROGRAM=0x… INTERFOLD_ADDRESS=0x… AVAILABILITY_SIGNER_PUBLIC_KEY=0x<64 bytes> \
//   AZTEC_NODE_URL=https://… pnpm deploy:votes
//
// The deployer is a throwaway account whose fees the network's SponsoredFPC pays. The contract pins the verification keys of
// the insecure-64 base circuits. It prints the contract address and the Aztec block to scan from; then set the program's
// `l2Program` (`CRISP_AZTEC_L2_ADDRESS=… CRISP_AZTEC_KIND=votes pnpm deploy:sepolia` in `../l1`, or `list`, or `gated`).
//
// The ID gate also needs ZKPASSPORT_DOMAIN (the site voters prove on) and ZKPASSPORT_REGISTRY (ZKPassport's registry on that network), and
// takes mock documents only with ALLOW_MOCK_DOCUMENTS=true. Gates do not depend on a voting contract: GATES=false deploys none.

import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import {
  connectAztec,
  deployCrispAztecGated,
  deployCrispAztecList,
  deployCrispAztecVotes,
  deployListGate,
  domainSeparator,
  getBaseVerificationKeys,
} from '@crisp-e3/aztec'
import { deployIdGate } from '@crisp-e3/aztec/passport'
import { destroyBBApi, setCircuits } from '@crisp-e3/sdk'
import { loadCircuits } from '@crisp-e3/sdk/insecure-64'
import { getAddress, isHex, type Hex } from 'viem'

import { ZKPASSPORT_VALIDITY_SECONDS } from './config'
import { CIRCUITS_VERSION, circuitsVersionField, domainHash } from '../zkpassport/src/index'

const required = (name: string): string => {
  const value = process.env[name]?.trim()
  if (!value) throw new Error(`${name} is required`)
  return value
}

const program = getAddress(required('CRISP_AZTEC_L1_PROGRAM'))
const interfold = getAddress(required('INTERFOLD_ADDRESS'))
const signerKey = required('AVAILABILITY_SIGNER_PUBLIC_KEY') as Hex
if (!isHex(signerKey)) throw new Error('AVAILABILITY_SIGNER_PUBLIC_KEY must be hex')

const DEPLOYERS = { votes: deployCrispAztecVotes, list: deployCrispAztecList, gated: deployCrispAztecGated }
const kind = (process.env.CRISP_AZTEC_KIND?.trim() || 'votes') as keyof typeof DEPLOYERS
if (!Object.hasOwn(DEPLOYERS, kind)) throw new Error('CRISP_AZTEC_KIND must be votes, list or gated')
const idGateParams = kind === 'gated' &&
  process.env.GATES !== 'false' && {
    zkpassportDomainHash: domainHash(required('ZKPASSPORT_DOMAIN')),
    zkpassportCircuitVersion: circuitsVersionField(CIRCUITS_VERSION),
    zkpassportValiditySeconds: ZKPASSPORT_VALIDITY_SECONDS,
    zkpassportRegistry: AztecAddress.fromStringUnsafe(required('ZKPASSPORT_REGISTRY')),
    allowMockDocuments: process.env.ALLOW_MOCK_DOCUMENTS === 'true',
  }

setCircuits(await loadCircuits())
const keys = await getBaseVerificationKeys()
destroyBBApi()

const session = await connectAztec(required('AZTEC_NODE_URL'))
try {
  const startBlock = await session.node.getBlockNumber()
  if (idGateParams && !(await session.node.getContract(idGateParams.zkpassportRegistry)))
    throw new Error('ZKPASSPORT_REGISTRY is not deployed on this network')
  const contract = await DEPLOYERS[kind](session, {
    l1Program: program,
    interfold,
    domainSeparator: domainSeparator(session.l1ChainId, program),
    availabilitySignerPublicKey: signerKey,
    encryptionVkHash: BigInt(keys.encryption.vkHash),
    crispVkHash: BigInt(keys.crisp.vkHash),
  })
  console.log(`CRISP_AZTEC_L2_ADDRESS=${contract.address.toString()}`)
  console.log(`AZTEC_START_BLOCK=${startBlock}`)
  if (idGateParams) {
    console.log(`ID_GATE=${(await deployIdGate(session, idGateParams)).toString()}`)
    console.log(`LIST_GATE=${(await deployListGate(session)).toString()}`)
  }
} finally {
  await session.stop()
}
