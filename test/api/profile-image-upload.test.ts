/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import path from 'node:path'
import http from 'node:http'
import fs from 'node:fs'
import { type AddressInfo } from 'node:net'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/profile/image/file', () => {
  void it('POST profile image file valid for JPG format', async () => {
    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', file)
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('POST profile image file invalid type', async () => {
    const file = path.resolve(__dirname, '../files/invalidProfileImageType.docx')

    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', file)

    assert.equal(res.status, 415)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes(`${config.get<string>('application.name')} (Express`))
    assert.ok(res.text.includes('Error: Profile image upload does not accept this file type'))
  })

  void it('POST profile image file forbidden for anonymous user', async () => {
    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    const res = await request(app)
      .post('/profile/image/file')
      .attach('file', file)

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })

  void it('POST profile image file rejected for unrecognizable file content', async () => {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', Buffer.from('not an image, just plain text content'), 'random.bin')

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('Error: Illegal file type'))
  })
})

void describe('/profile/image/url', () => {
  void it('POST profile image URL valid for image available online', async () => {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', 'cataas.com/cat')
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('POST profile image URL redirects even for invalid image URL', async () => {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', 'https://notanimage.here/100/100')
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('POST profile image URL forbidden for anonymous user', { skip: 'FIXME runs into "socket hang up"' }, async () => {
    const res = await request(app)
      .post('/profile/image/url')
      .field('imageUrl', 'cataas.com/cat')

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })

  void it('POST valid image with tampered content length', async () => {
    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .set('Content-Length', '42')
      .attach('file', file)
      .redirects(0)

    assert.equal(res.status, 302)
    assert.ok(res.headers.location?.includes('/profile'))
  })
})

void describe('/profile/image/url (with local mock server)', () => {
  let mockServer: http.Server
  let mockPort: number
  let token: string
  let userId: number
  let mockRequestCount = 0

  before(async () => {
    const { token: userToken } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })
    token = userToken
    userId = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).data.id

    const imageBuffer = fs.readFileSync(path.resolve(__dirname, '../files/validProfileImage.jpg'))

    mockServer = http.createServer((req, res) => {
      mockRequestCount++
      res.statusCode = 200
      res.setHeader('Content-Type', 'image/jpeg')
      res.end(imageBuffer)
    })
    await new Promise<void>((resolve) => { mockServer.listen(0, resolve) })
    mockPort = (mockServer.address() as AddressInfo).port
  })

  beforeEach(() => {
    mockRequestCount = 0
    for (const ext of ['jpg', 'png', 'gif']) {
      fs.rmSync(`frontend/dist/frontend/assets/public/images/uploads/${userId}.${ext}`, { force: true })
    }
  })

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      mockServer.close((err) => { err != null ? reject(err) : resolve() })
    })
  })

  async function assertRejectedUrl (imageUrl: string) {
    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', imageUrl)
      .redirects(0)

    assert.equal(res.status, 302)
    for (const ext of ['jpg', 'png', 'gif']) {
      assert.equal(fs.existsSync(`frontend/dist/frontend/assets/public/images/uploads/${userId}.${ext}`), false)
    }
    assert.equal(mockRequestCount, 0)
  }

  void it('rejects HTTP profile image URLs without connecting', async () => {
    await assertRejectedUrl(`http://localhost:${mockPort}/photo.jpg`)
  })

  void it('rejects loopback IPv4 profile image URLs without connecting', async () => {
    await assertRejectedUrl(`https://127.0.0.1:${mockPort}/photo.jpg`)
  })

  void it('rejects cloud metadata profile image URLs without connecting', async () => {
    await assertRejectedUrl('https://169.254.169.254/latest/meta-data/')
  })

  void it('rejects loopback IPv6 profile image URLs without connecting', async () => {
    await assertRejectedUrl(`https://[::1]:${mockPort}/x.png`)
  })

  void it('rejects IPv4-mapped loopback profile image URLs without connecting', async () => {
    await assertRejectedUrl(`https://[::ffff:127.0.0.1]:${mockPort}/x.png`)
  })

  void it('rejects hostnames resolving to loopback without connecting', async () => {
    await assertRejectedUrl(`https://localhost:${mockPort}/photo.jpg`)
  })
})
