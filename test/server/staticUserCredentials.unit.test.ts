/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { StaticUser } from '../../data/staticData'
import { resolveSeedCredentials } from '../../data/staticUserCredentials'

const staticUser: StaticUser = {
  email: 'user@example.test',
  password: 'known-password',
  key: 'admin',
  role: 'admin',
  totpSecret: 'JBSWY3DPEHPK3PXP',
  securityQuestion: { id: 1, answer: 'known-answer' },
  passkeys: [{
    credentialID: 'credential-id',
    publicKey: 'public-key'
  }]
}

void describe('resolveSeedCredentials', () => {
  void it('returns static credentials unchanged when enabled', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: true })

    assert.deepEqual(credentials, {
      password: staticUser.password,
      totpSecret: staticUser.totpSecret,
      securityAnswer: staticUser.securityQuestion?.answer,
      passkeys: staticUser.passkeys
    })
  })

  void it('generates unique random passwords instead of static passwords when disabled', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false })
    const secondCredentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false })

    assert.notEqual(credentials.password, staticUser.password)
    assert.notEqual(credentials.password, secondCredentials.password)
    assert.ok(credentials.password.length >= 32)
  })

  void it('uses the configured password for the admin account', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false, adminPassword: 'configured-password' })

    assert.equal(credentials.password, 'configured-password')
  })

  void it('ignores the configured admin password for non-admin users', () => {
    const user = { ...staticUser, key: 'customer', role: 'customer' } satisfies StaticUser
    const credentials = resolveSeedCredentials(user, { useStaticCredentials: false, adminPassword: 'configured-password' })

    assert.notEqual(credentials.password, 'configured-password')
  })

  void it('generates a random password when the configured admin password is empty', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false, adminPassword: '' })

    assert.notEqual(credentials.password, staticUser.password)
    assert.ok(credentials.password.length >= 32)
  })

  void it('generates a base32 TOTP secret only for users with a static secret', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false })
    const userWithoutTotp = { ...staticUser, totpSecret: undefined }
    const credentialsWithoutTotp = resolveSeedCredentials(userWithoutTotp, { useStaticCredentials: false })

    assert.notEqual(credentials.totpSecret, staticUser.totpSecret)
    assert.match(credentials.totpSecret ?? '', /^[A-Z2-7]+$/)
    assert.equal(credentialsWithoutTotp.totpSecret, undefined)
  })

  void it('generates a random security answer only for users with a security question', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false })
    const userWithoutQuestion = { ...staticUser, securityQuestion: undefined }
    const credentialsWithoutQuestion = resolveSeedCredentials(userWithoutQuestion, { useStaticCredentials: false })

    assert.notEqual(credentials.securityAnswer, staticUser.securityQuestion?.answer)
    assert.ok((credentials.securityAnswer?.length ?? 0) >= 32)
    assert.equal(credentialsWithoutQuestion.securityAnswer, undefined)
  })

  void it('does not seed passkeys when static credentials are disabled', () => {
    const credentials = resolveSeedCredentials(staticUser, { useStaticCredentials: false })

    assert.equal(credentials.passkeys, undefined)
  })
})
