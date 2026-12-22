/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { describe, it, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { orderConfirmation } from '../../routes/orderHistory'
import { orderConfirmationsDir } from '../../routes/order'
import * as db from '../../data/mongodb'
import * as security from '../../lib/insecurity'

void describe('orderHistory', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    mock.restoreAll()
    req = { params: { id: 'abcd-0123456789abcdef' }, headers: {} }
    res = {
      headersSent: false,
      sendFile: mock.fn(),
      sendStatus: mock.fn()
    }
    next = mock.fn()
  })

  void it('returns 404 when an order belongs to another user', async () => {
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1 } }))
    mock.method(db.ordersCollection, 'findOne', async () => ({ UserId: 2 }))

    await orderConfirmation()(req, res, next)

    assert.equal(res.sendStatus.mock.calls[0].arguments[0], 404)
    assert.equal(res.sendFile.mock.calls.length, 0)
  })

  void it('sends the owner’s confirmation PDF from the orders directory', async () => {
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1 } }))
    mock.method(db.ordersCollection, 'findOne', async () => ({ UserId: 1 }))

    await orderConfirmation()(req, res, next)

    const filePath = res.sendFile.mock.calls[0].arguments[0] as string
    assert.equal(filePath, path.join(orderConfirmationsDir, `order_${req.params.id}.pdf`))
    assert.ok(filePath.startsWith(`${orderConfirmationsDir}${path.sep}`))
  })

  void it('returns 404 when the confirmation PDF is missing', async () => {
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1 } }))
    mock.method(db.ordersCollection, 'findOne', async () => ({ UserId: 1 }))
    res.sendFile = mock.fn((_filePath: string, callback: (error: Error) => void) => { callback(new Error('File not found')) })

    await orderConfirmation()(req, res, next)

    assert.equal(res.sendStatus.mock.calls[0].arguments[0], 404)
  })
})
