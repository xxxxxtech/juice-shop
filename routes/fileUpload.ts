/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import vm from 'node:vm'
import path from 'node:path'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import yaml from 'js-yaml'
import unzipper from 'unzipper'
import { type NextFunction, type Request, type Response } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as utils from '../lib/utils'
import { parseXmlString } from '../lib/xml'

const complaintsDir = path.resolve('uploads/complaints')
const maxZipEntries = 100
const maxZipExtractedBytes = 10 * 1024 * 1024

class ZipValidationError extends Error {}

function ensureFileIsPassed ({ file }: Request, res: Response, next: NextFunction) {
  if (file != null) {
    next()
  } else {
    return res.status(400).json({ error: 'File is not passed' })
  }
}

async function extractZipBuffer (buffer: Buffer) {
  const directory = await unzipper.Open.buffer(buffer)
  const entries = directory.files.filter(entry => entry.type !== 'Directory')
  challengeUtils.solveIf(challenges.fileWriteChallenge, () => entries.some(entry => path.resolve(complaintsDir, entry.path) === path.resolve('ftp/legal.md')))
  if (entries.length > maxZipEntries) {
    throw new ZipValidationError('Zip file contains too many entries')
  }
  if (entries.reduce((total, entry) => total + entry.uncompressedSize, 0) > maxZipExtractedBytes) {
    throw new ZipValidationError('Zip file exceeds the maximum extracted size')
  }

  const validatedEntries = entries.map(entry => {
    if (entry.path.includes('\0')) {
      throw new ZipValidationError('Zip file contains an invalid entry path')
    }
    const target = path.resolve(complaintsDir, entry.path)
    if (!target.startsWith(complaintsDir + path.sep)) {
      throw new ZipValidationError('Zip file contains entries outside the upload directory')
    }
    return { entry, target }
  })

  let totalExtractedBytes = 0
  for (const { entry, target } of validatedEntries) {
    await fs.promises.mkdir(path.dirname(target), { recursive: true })
    const limiter = new Transform({
      transform (chunk, _encoding, callback) {
        totalExtractedBytes += Buffer.byteLength(chunk)
        if (totalExtractedBytes > maxZipExtractedBytes) {
          callback(new ZipValidationError('Zip file exceeds the maximum extracted size'))
        } else {
          callback(null, chunk)
        }
      }
    })
    await pipeline(entry.stream(), limiter, fs.createWriteStream(target))
  }
}

async function handleZipFileUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (!(file?.originalname?.toLowerCase().endsWith('.zip') ?? false)) {
    next()
    return
  }
  if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.fileWriteChallenge)) {
    try {
      await extractZipBuffer(file.buffer)
    } catch (err) {
      if (err instanceof ZipValidationError) {
        res.status(400).json({ error: err.message })
        return
      }
      next(err)
      return
    }
  }
  res.status(204).end()
}

function checkUploadSize ({ file }: Request, res: Response, next: NextFunction) {
  if (file != null) {
    challengeUtils.solveIf(challenges.uploadSizeChallenge, () => { return file?.size > 100000 })
  }
  next()
}

function checkFileType ({ file }: Request, res: Response, next: NextFunction) {
  const fileType = file?.originalname.substr(file.originalname.lastIndexOf('.') + 1).toLowerCase()
  const allowedFileTypes = ['pdf', 'xml', 'zip', 'yml', 'yaml']
  challengeUtils.solveIf(challenges.uploadTypeChallenge, () => {
    return !fileType || !allowedFileTypes.includes(fileType)
  })
  next()
}

async function handleXmlUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (!(file?.originalname?.toLowerCase().endsWith('.xml') ?? false)) {
    next()
    return
  }
  challengeUtils.solveIf(challenges.deprecatedInterfaceChallenge, () => { return true })
  if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)) { // XXE attacks in Docker/Heroku containers regularly cause "segfault" crashes
    const data = file.buffer.toString()
    try {
      const xmlString = await parseXmlString(data)
      challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
      res.status(410)
      next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : String(err)
      if (errorMessage.includes('Script execution timed out')) {
        if (challengeUtils.notSolved(challenges.xxeDosChallenge)) {
          challengeUtils.solve(challenges.xxeDosChallenge)
        }
        res.status(503)
        next(new Error('Sorry, we are temporarily not available! Please try again later.'))
      } else {
        res.status(410)
        next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + errorMessage + ' (' + file.originalname + ')'))
      }
    }
  } else {
    res.status(410)
    next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'))
  }
}

function handleYamlUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (!((file?.originalname?.toLowerCase().endsWith('.yml') ?? false) || (file?.originalname?.toLowerCase().endsWith('.yaml') ?? false))) {
    res.status(204).end()
    return
  }
  challengeUtils.solveIf(challenges.deprecatedInterfaceChallenge, () => { return true })
  if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)) {
    const data = file.buffer.toString()
    try {
      const sandbox = { yaml, data }
      vm.createContext(sandbox)
      const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
      res.status(410)
      next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(yamlString, 400) + ' (' + file.originalname + ')'))
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : String(err)
      if (errorMessage.includes('Invalid string length') || errorMessage.includes('Script execution timed out')) {
        if (challengeUtils.notSolved(challenges.yamlBombChallenge)) {
          challengeUtils.solve(challenges.yamlBombChallenge)
        }
        res.status(503)
        next(new Error('Sorry, we are temporarily not available! Please try again later.'))
      } else {
        res.status(410)
        next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + errorMessage + ' (' + file.originalname + ')'))
      }
    }
  } else {
    res.status(410)
    next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'))
  }
}

export {
  ensureFileIsPassed,
  handleZipFileUpload,
  checkUploadSize,
  checkFileType,
  handleXmlUpload,
  handleYamlUpload
}
