/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { EventEmitter } from 'node:events'
import dns from 'node:dns'
import https from 'node:https'
import { Readable } from 'node:stream'
import { describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import { type IncomingMessage } from 'node:http'
import { type LookupAddress, type LookupOptions } from 'node:dns'
import { type RequestOptions as HttpsRequestOptions } from 'node:https'
import { fetchProfileImage, isBlockedAddress, safeLookup } from '../../routes/profileImageUrlUpload'

class FakeRequest extends EventEmitter {
  destroy (error?: Error) {
    if (error != null) process.nextTick(() => { this.emit('error', error) })
    return this
  }
}

function fakeResponse (statusCode: number, headers: IncomingMessage['headers'], body: Buffer): IncomingMessage {
  const response = Readable.from([body]) as IncomingMessage
  response.statusCode = statusCode
  response.headers = headers
  return response
}

function mockGetResponse (statusCode: number, headers: IncomingMessage['headers'], body: Buffer) {
  return mock.method(https, 'get', (_url: string | URL, _options: HttpsRequestOptions, callback: (response: IncomingMessage) => void) => {
    process.nextTick(() => { callback(fakeResponse(statusCode, headers, body)) })
    return new FakeRequest() as ReturnType<typeof https.get>
  })
}

void describe('profileImageUrlUpload', () => {
  void describe('isBlockedAddress', () => {
    void it('blocks private, reserved, and local IPv4 and IPv6 addresses', () => {
      for (const address of [
        '127.0.0.1',
        '169.254.169.254',
        '10.1.2.3',
        '172.16.0.1',
        '192.0.0.1',
        '192.0.2.1',
        '192.88.99.1',
        '192.168.1.1',
        '100.64.0.1',
        '0.0.0.0',
        '198.18.0.1',
        '198.51.100.1',
        '203.0.113.1',
        '224.0.0.1',
        '240.0.0.1',
        '::',
        '::1',
        '::ffff:8.8.8.8',
        '64:ff9b::1',
        '64:ff9b:1::1',
        '100::1',
        '2001:db8::1',
        '2002::1',
        'fc00::1',
        'fe80::1',
        'fec0::1',
        'ff00::1',
        'fd00::1',
        '::ffff:127.0.0.1',
        '::ffff:a9fe:a9fe'
      ]) {
        assert.equal(isBlockedAddress(address), true, `${address} should be blocked`)
      }
    })

    void it('allows public IPv4 and IPv6 addresses', () => {
      for (const address of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) {
        assert.equal(isBlockedAddress(address), false, `${address} should be allowed`)
      }
    })

    void it('blocks non-IP input', () => {
      assert.equal(isBlockedAddress('example.com'), true)
    })
  })

  void describe('fetchProfileImage', () => {
    void it('rejects non-HTTPS URLs and blocked IP literals before making a request', async () => {
      const get = mock.method(https, 'get', () => {
        throw new Error('https.get should not be called')
      })

      for (const url of [
        'http://example.com/image.jpg',
        'file:///etc/passwd',
        'data:image/png;base64,AA==',
        'https://user:password@example.com/image.jpg',
        'https://127.0.0.1/image.jpg',
        'https://[::1]/image.jpg'
      ]) {
        await assert.rejects(fetchProfileImage(url))
      }

      assert.equal(get.mock.calls.length, 0)
    })

    void it('returns an image buffer and extension derived from Content-Type', async () => {
      const image = Buffer.from('image data')
      mockGetResponse(200, { 'content-type': 'image/png; charset=binary' }, image)

      const result = await fetchProfileImage('https://example.com/photo.jpg')

      assert.equal(result.ext, 'png')
      assert.deepEqual(result.buffer, image)
    })

    void it('rejects non-200 responses', async () => {
      mockGetResponse(302, { 'content-type': 'image/png' }, Buffer.from('redirect'))

      await assert.rejects(fetchProfileImage('https://example.com/photo.png'))
    })

    void it('rejects unsupported content types', async () => {
      mockGetResponse(200, { 'content-type': 'text/html' }, Buffer.from('not an image'))

      await assert.rejects(fetchProfileImage('https://example.com/photo.png'))
    })

    void it('rejects SVG content types', async () => {
      mockGetResponse(200, { 'content-type': 'image/svg+xml' }, Buffer.from('<svg/>'))

      await assert.rejects(fetchProfileImage('https://example.com/photo.svg'))
    })

    void it('rejects response bodies larger than 200000 bytes', async () => {
      mockGetResponse(200, { 'content-type': 'image/jpeg' }, Buffer.alloc(200001))

      await assert.rejects(fetchProfileImage('https://example.com/photo.jpg'))
    })

    void it('rejects Content-Length values larger than 200000 bytes', async () => {
      mockGetResponse(200, { 'content-type': 'image/jpeg', 'content-length': '200001' }, Buffer.alloc(0))

      await assert.rejects(fetchProfileImage('https://example.com/photo.jpg'))
    })
  })

  void describe('safeLookup', () => {
    void it('rejects DNS results containing a blocked address', async () => {
      mock.method(dns, 'lookup', (_hostname: string, _options: LookupOptions, callback: (error: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void) => {
        callback(null, [{ address: '127.0.0.1', family: 4 }])
      })

      await assert.rejects(new Promise<void>((resolve, reject) => {
        safeLookup('example.com', { all: true }, (error) => {
          if (error != null) reject(error)
          else resolve()
        })
      }))
    })
  })
})
