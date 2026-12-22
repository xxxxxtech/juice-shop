/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import dns from 'node:dns'
import https from 'node:https'
import net, { type LookupFunction } from 'node:net'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const blockedIpv4Addresses = new net.BlockList()
const blockedIpv6Addresses = new net.BlockList()

for (const [subnet, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4]
] as const) {
  blockedIpv4Addresses.addSubnet(subnet, prefix, 'ipv4')
}

for (const [subnet, prefix] of [
  ['::', 128],
  ['::1', 128],
  ['::ffff:0:0', 96],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['fc00::', 7],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8]
] as const) {
  blockedIpv6Addresses.addSubnet(subnet, prefix, 'ipv6')
}

export function isBlockedAddress (address: string): boolean {
  const family = net.isIP(address)
  if (family === 0) return true
  return family === 4
    ? blockedIpv4Addresses.check(address, 'ipv4')
    : blockedIpv6Addresses.check(address, 'ipv6')
}

export const safeLookup: LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error != null) {
      callback(error, '')
      return
    }

    const blockedAddress = addresses.find(({ address }) => isBlockedAddress(address))
    if (blockedAddress != null) {
      const lookupError = new Error(`Blocked address: ${blockedAddress.address}`) as NodeJS.ErrnoException
      lookupError.code = 'EACCES'
      callback(lookupError, '')
      return
    }

    if (options.all) {
      callback(null, addresses)
      return
    }

    const address = addresses[0]
    if (address == null) {
      const lookupError = new Error(`No addresses found for ${hostname}`) as NodeJS.ErrnoException
      lookupError.code = 'ENOTFOUND'
      callback(lookupError, '')
      return
    }
    callback(null, address.address, address.family)
  })
}

export async function fetchProfileImage (rawUrl: string): Promise<{ buffer: Buffer, ext: string }> {
  const url = new URL(rawUrl)
  if (url.protocol !== 'https:') throw new Error('Only HTTPS URLs are allowed')
  if (url.username !== '' || url.password !== '') throw new Error('URLs with credentials are not allowed')

  const hostname = url.hostname.replace(/^\[|\]$/g, '')
  if (net.isIP(hostname) !== 0 && isBlockedAddress(hostname)) {
    throw new Error('Blocked IP address')
  }

  const extensions: Record<string, string> = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/gif': 'gif'
  }

  return await new Promise<{ buffer: Buffer, ext: string }>((resolve, reject) => {
    const request = https.get(url, { lookup: safeLookup, timeout: 10000 }, (response) => {
      response.on('error', reject)
      if (response.statusCode !== 200) {
        const error = new Error('URL returned a non-200 status code')
        reject(error)
        request.destroy(error)
        return
      }

      const contentLength = response.headers['content-length']
      if (contentLength !== undefined && Number(contentLength) > 200000) {
        const error = new Error('Image exceeds the maximum size')
        reject(error)
        request.destroy(error)
        return
      }

      const contentType = response.headers['content-type']
      const mediaType = typeof contentType === 'string' ? contentType.split(';')[0].trim().toLowerCase() : ''
      const ext = extensions[mediaType]
      if (ext === undefined) {
        const error = new Error('URL returned an unsupported image type')
        reject(error)
        request.destroy(error)
        return
      }

      const chunks: Buffer[] = []
      let size = 0
      response.on('data', (chunk: Buffer | string) => {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
        size += buffer.length
        if (size > 200000) {
          const error = new Error('Image exceeds the maximum size')
          reject(error)
          request.destroy(error)
          return
        }
        chunks.push(buffer)
      })
      response.on('end', () => {
        resolve({ buffer: Buffer.concat(chunks), ext })
      })
    })

    request.on('error', reject)
    request.on('timeout', () => {
      request.destroy(new Error('Request timed out'))
    })
  })
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const { buffer, ext } = await fetchProfileImage(url)
          await fs.promises.writeFile(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, buffer)
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
