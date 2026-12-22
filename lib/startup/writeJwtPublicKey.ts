/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { mkdir, writeFile } from 'node:fs/promises'
import * as security from '../insecurity'

const writeJwtPublicKey = async () => {
  await mkdir('encryptionkeys', { recursive: true })
  await writeFile('encryptionkeys/jwt.pub', security.publicKey)
}

export default writeJwtPublicKey
