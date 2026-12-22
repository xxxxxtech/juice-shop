/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import * as utils from '../../lib/utils'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('HTTP access log', () => {
  void it('logs request paths without query strings', async () => {
    await request(app)
      .get('/rest/products/search?q=s3cr3tQueryValue')
      .expect(200)

    const logFile = path.resolve('logs/access.log.' + utils.toISO8601(new Date()))
    let log = ''
    for (let attempt = 0; attempt < 10; attempt++) {
      try {
        log = await readFile(logFile, 'utf8')
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
      if (log.includes('/rest/products/search')) break
      await new Promise(resolve => setTimeout(resolve, 100))
    }

    assert.ok(log.includes('/rest/products/search'))
    assert.ok(!log.includes('s3cr3tQueryValue'))
  })
})
