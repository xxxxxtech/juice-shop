/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { Readable } from 'node:stream'
import unzipper from 'unzipper'
import { challenges } from '../../data/datacache'
import { type Challenge } from '@juice-shop/data/types'
import * as utils from '../../lib/utils'
import { checkUploadSize, checkFileType, handleZipFileUpload } from '../../routes/fileUpload'

const maxZipExtractedBytes = 10 * 1024 * 1024

void describe('fileUpload', () => {
  let req: any
  let res: any
  let save: any
  let next: any

  beforeEach(() => {
    req = { file: { originalname: '' } }
    res = {}
    save = () => ({
      then () { }
    })
    next = mock.fn()
    challenges.fileWriteChallenge = { solved: false, save } as unknown as Challenge
  })

  void describe('should not solve "uploadSizeChallenge" when file size is', () => {
    const sizes = [0, 1, 100, 1000, 10000, 99999, 100000]
    sizes.forEach(size => {
      void it(`${size} bytes`, () => {
        challenges.uploadSizeChallenge = { solved: false, save } as unknown as Challenge
        req.file.size = size

        checkUploadSize(req, res, () => {})

        assert.equal(challenges.uploadSizeChallenge.solved, false)
      })
    })
  })

  void it('should solve "uploadSizeChallenge" when file size exceeds 100000 bytes', () => {
    challenges.uploadSizeChallenge = { solved: false, save } as unknown as Challenge
    req.file.size = 100001

    checkUploadSize(req, res, () => {})

    assert.equal(challenges.uploadSizeChallenge.solved, true)
  })

  void it('should solve "uploadTypeChallenge" when file type is not PDF', () => {
    challenges.uploadTypeChallenge = { solved: false, save } as unknown as Challenge
    req.file.originalname = 'hack.exe'

    checkFileType(req, res, () => {})

    assert.equal(challenges.uploadTypeChallenge.solved, true)
  })

  void it('should not solve "uploadTypeChallenge" when file type is PDF', () => {
    challenges.uploadTypeChallenge = { solved: false, save } as unknown as Challenge
    req.file.originalname = 'hack.pdf'

    checkFileType(req, res, () => {})

    assert.equal(challenges.uploadTypeChallenge.solved, false)
  })

  void describe('handleZipFileUpload', () => {
    async function uploadZipEntries (entries: any[]) {
      mock.method(unzipper.Open, 'buffer', async () => ({ files: entries } as any))
      req.file = { originalname: 'test.zip', buffer: Buffer.from('zip') }
      res = {
        status (status: number) {
          this.statusCode = status
          return this
        },
        json (body: any) {
          this.body = body
          return this
        },
        end () {
          return this
        }
      }
      await handleZipFileUpload(req, res, next)
    }

    function entry (entryPath: string, content: Buffer = Buffer.from('test'), uncompressedSize = content.length) {
      return {
        path: entryPath,
        type: 'File',
        uncompressedSize,
        stream: () => Readable.from([content])
      }
    }

    void it('rejects traversal paths without writing and still solves fileWriteChallenge', async () => {
      assert.equal(utils.isChallengeEnabled(challenges.fileWriteChallenge), true)
      const legalFile = path.resolve('ftp/legal.md')
      const originalFileExists = fs.existsSync(legalFile)
      const originalContent = originalFileExists ? await fs.promises.readFile(legalFile) : undefined

      await uploadZipEntries([entry('../../ftp/legal.md')])

      assert.equal(res.statusCode, 400)
      assert.equal(fs.existsSync(legalFile), originalFileExists)
      if (originalContent) {
        assert.deepEqual(await fs.promises.readFile(legalFile), originalContent)
      }
      assert.equal(challenges.fileWriteChallenge.solved, true)
    })

    void it('rejects entry paths containing null bytes', async () => {
      await uploadZipEntries([entry('invalid\0.txt')])

      assert.equal(res.statusCode, 400)
      assert.equal(res.body.error, 'Zip file contains an invalid entry path')
    })

    void it('rejects archives with more than 100 entries', async () => {
      await uploadZipEntries(Array.from({ length: 101 }, (_, index) => entry(`${index}.txt`)))

      assert.equal(res.statusCode, 400)
      assert.equal(res.body.error, 'Zip file contains too many entries')
    })

    void it('rejects archives whose declared extracted size exceeds the limit', async () => {
      await uploadZipEntries([entry('large.txt', Buffer.from('test'), maxZipExtractedBytes + 1)])

      assert.equal(res.statusCode, 400)
      assert.equal(res.body.error, 'Zip file exceeds the maximum extracted size')
    })

    void it('rejects streams that exceed the extracted size limit', async () => {
      await uploadZipEntries([entry('large.txt', Buffer.alloc(maxZipExtractedBytes + 1), 1)])

      assert.equal(res.statusCode, 400)
      assert.equal(res.body.error, 'Zip file exceeds the maximum extracted size')
    })

    void it('writes valid entries inside uploads/complaints', async () => {
      const fileName = `test-${randomUUID()}.txt`
      const target = path.resolve('uploads/complaints', fileName)

      try {
        await uploadZipEntries([entry(fileName)])

        assert.equal(res.statusCode, 204)
        assert.deepEqual(await fs.promises.readFile(target), Buffer.from('test'))
      } finally {
        await fs.promises.rm(target, { force: true })
      }
    })
  })
})
