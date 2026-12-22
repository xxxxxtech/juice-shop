/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomBytes } from 'node:crypto'
import { generateSecret } from 'otplib'
import type { StaticUser, StaticUserPasskey } from './staticData'

export interface SeedCredentials {
  password: string
  totpSecret?: string
  securityAnswer?: string
  passkeys?: StaticUserPasskey[]
}

export function resolveSeedCredentials (user: StaticUser, options: { useStaticCredentials: boolean, adminPassword?: string }): SeedCredentials {
  if (options.useStaticCredentials) {
    return {
      password: user.password,
      totpSecret: user.totpSecret,
      securityAnswer: user.securityQuestion?.answer,
      passkeys: user.passkeys
    }
  }

  const randomCredential = () => randomBytes(32).toString('base64url')

  return {
    password: user.key === 'admin' && options.adminPassword ? options.adminPassword : randomCredential(),
    totpSecret: user.totpSecret != null ? generateSecret() : undefined,
    securityAnswer: user.securityQuestion != null ? randomCredential() : undefined,
    passkeys: undefined
  }
}
