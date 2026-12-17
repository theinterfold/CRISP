// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { AbiCoder, getAddress, id, keccak256 } from 'ethers'

export interface GuestPin {
  exe_commit: string
  vm_commit: string
  vmexe_sha256: string
  image_id: string
}

export interface OpenVmImages {
  halo2_verifier: string
  guests: Record<'guest' | 'guest-avail', GuestPin>
}

/** `IMAGE_DOMAIN` of `OpenVmReceiptVerifier`. */
const IMAGE_DOMAIN = id('INTERFOLD_OPENVM_RECEIPT_V1')

/** The pins of the two OpenVM guests (`openvm-images.json` at the repository root): the one source of their identities. */
export function readOpenVmImages(): OpenVmImages {
  const file = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', 'openvm-images.json')
  const images = JSON.parse(readFileSync(file, 'utf8')) as OpenVmImages
  for (const name of ['guest', 'guest-avail'] as const) {
    const pin = images.guests[name]
    // A pin that does not hash to its own image id is a corrupt file, whichever field was edited.
    const derived = imageIdOf(images.halo2_verifier, pin.exe_commit, pin.vm_commit)
    if (derived.toLowerCase() !== pin.image_id.toLowerCase()) {
      throw new Error(
        `openvm-images.json: ${name} has image id ${pin.image_id}, but its commitments and the Halo2 verifier give ${derived}`,
      )
    }
  }
  return { ...images, halo2_verifier: getAddress(images.halo2_verifier) }
}

/** What `OpenVmReceiptVerifier`'s constructor derives: the receipt identity of one guest on one Halo2 verifier. */
export function imageIdOf(halo2Verifier: string, appExeCommit: string, appVmCommit: string): string {
  return keccak256(
    AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'address', 'bytes32', 'bytes32'],
      [IMAGE_DOMAIN, halo2Verifier, appExeCommit, appVmCommit],
    ),
  )
}
