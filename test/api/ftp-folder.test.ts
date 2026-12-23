/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/ftp', () => {
  void it('GET does not serve a directory listing', async () => {
    const res = await request(app)
      .get('/ftp')
    assert.equal(res.status, 404)
    assert.ok(!res.text.includes('listing directory'))
  })

  void it('GET /ftp/ does not serve a directory listing', async () => {
    const res = await request(app)
      .get('/ftp/')
    assert.equal(res.status, 404)
    assert.ok(!res.text.includes('listing directory'))
  })

  for (const file of ['acquisitions.md', 'announcement_encrypted.md', 'incident-support.kdbx', 'legal.md', 'order_0000-0000000000000000.pdf']) {
    void it(`GET /ftp/${file} returns 404`, async () => {
      const res = await request(app)
        .get(`/ftp/${file}`)
      assert.equal(res.status, 404)
    })
  }

  for (const file of ['eastere.gg', 'suspicious_errors.yml', 'coupons_2013.md.bak', 'package.json.bak', 'encrypt.pyc']) {
    for (const suffix of ['.md', '.pdf']) {
      void it(`GET /ftp/${file} via Poison Null Byte attack with ${suffix} suffix returns 404`, async () => {
        const res = await request(app)
          .get(`/ftp/${file}%2500${suffix}`)
          .buffer(true)
        assert.equal(res.status, 404)
      })
    }
  }

  void it('GET a file whose name contains a "/" returns 404', async () => {
    const res = await request(app)
      .get('/ftp/%2fetc%2fos-release%2500.md')
    assert.equal(res.status, 404)
  })

  void it('GET /ftp/acquisitions.md with a customer token returns 404', async () => {
    const { token } = await login(app, {
      email: 'jim@' + config.get<string>('application.domain'),
      password: 'ncc-1701'
    })
    const res = await request(app)
      .get('/ftp/acquisitions.md')
      .set({ Authorization: `Bearer ${token}` })
    assert.equal(res.status, 404)
  })

  void it('GET a file in /ftp/quarantine returns 404', async () => {
    const res = await request(app)
      .get('/ftp/quarantine/juicy_malware_windows_64.exe.url')
    assert.equal(res.status, 404)
  })
})
