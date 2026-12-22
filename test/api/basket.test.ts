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
import { QuantityModel } from '../../models/quantity'
import { WalletModel } from '../../models/wallet'
import { BasketItemModel } from '../../models/basketitem'
import * as db from '../../data/mongodb'
import * as security from '../../lib/insecurity'

let app: Express
let authHeader: { Authorization: string, 'content-type': string }
let basketId: number

const validCoupon = security.generateCoupon(15)
const outdatedCoupon = security.generateCoupon(20, new Date(2001, 0, 1))
const forgedCoupon = security.generateCoupon(99)

before(
  async () => {
    const result = await createTestApp()
    app = result.app

    const { token, bid } = await login(app, {
      email: 'jim@juice-sh.op',
      password: 'ncc-1701'
    })
    basketId = bid
    authHeader = {
      Authorization: 'Bearer ' + token,
      'content-type': 'application/json'
    }
  },
  { timeout: 60000 }
)

void describe('/rest/basket/:id', () => {
  void it('GET existing basket by id is not allowed via public API', async () => {
    const res = await request(app).get('/rest/basket/1')
    assert.equal(res.status, 401)
  })

  void it('GET basket returns 404 when requesting non-existing basket id', async () => {
    const res = await request(app).get('/rest/basket/4711').set(authHeader)
    assert.equal(res.status, 404)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.status, 'error')
    assert.equal(res.body.message, 'Basket not found')
    assert.equal(res.body.data, undefined)
  })

  void it('GET own existing basket with contained products by id', async () => {
    const res = await request(app).get(`/rest/basket/${basketId}`).set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.id, basketId)
    assert.ok(res.body.data.Products.length > 0)
  })

  void it('GET basket should not return data for forged JWTs', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
    const payload = Buffer.from(JSON.stringify({ data: { email: 'jim@juice-sh.op' }, iat: 1508639612, exp: 9999999999 })).toString('base64url')
    const unsignedToken = `${header}.${payload}.`
    const res = await request(app)
      .get('/rest/basket/1')
      .set({ Authorization: 'Bearer ' + unsignedToken, 'content-type': 'application/json' })
    assert.equal(res.status, 404)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.status, 'error')
    assert.equal(res.body.message, 'Basket not found')
    assert.equal(res.body.data, undefined)
  })
})

void describe('/api/Baskets', () => {
  void it('POST new basket is not part of API', async () => {
    const res = await request(app)
      .post('/api/Baskets')
      .set(authHeader)
      .send({ UserId: 1 })
    assert.equal(res.status, 500)
  })

  void it('GET all baskets is not part of API', async () => {
    const res = await request(app).get('/api/Baskets').set(authHeader)
    assert.equal(res.status, 500)
  })
})

void describe('/api/Baskets/:id', () => {
  void it('GET existing basket is not part of API', async () => {
    const res = await request(app).get('/api/Baskets/1').set(authHeader)
    assert.equal(res.status, 500)
  })

  void it('PUT update existing basket is not part of API', async () => {
    const res = await request(app)
      .put('/api/Baskets/1')
      .set(authHeader)
      .send({ UserId: 2 })
    assert.equal(res.status, 500)
  })

  void it('DELETE existing basket is not part of API', async () => {
    const res = await request(app).delete('/api/Baskets/1').set(authHeader)
    assert.equal(res.status, 500)
  })
})

void describe('/rest/basket/:id', () => {
  void it('GET basket of another user returns 404 without basket data', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const res = await request(app)
      .get('/rest/basket/2')
      .set({ Authorization: 'Bearer ' + token })
    assert.equal(res.status, 404)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.status, 'error')
    assert.equal(res.body.message, 'Basket not found')
    assert.equal(res.body.data, undefined)
  })
})

void describe('/rest/basket/:id/checkout', () => {
  void it('POST placing an order for a basket is not allowed via public API', async () => {
    const res = await request(app).post('/rest/basket/1/checkout')
    assert.equal(res.status, 401)
  })

  void it('POST placing an order for an existing basket returns orderId', async () => {
    const res = await request(app).post(`/rest/basket/${basketId}/checkout`).set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('POST placing an order for a non-existing basket returns 404', async () => {
    const res = await request(app).post('/rest/basket/42/checkout').set(authHeader)
    assert.equal(res.status, 404)
    assert.deepEqual(res.body, { status: 'error', message: 'Basket with id=42 does not exist.' })
  })

  void it('POST placing an order for another user basket does not change its items', async () => {
    const itemCount = await BasketItemModel.count({ where: { BasketId: 1 } })
    assert.ok(itemCount > 0)

    const res = await request(app).post('/rest/basket/1/checkout').set(authHeader)
    const itemCountAfterCheckout = await BasketItemModel.count({ where: { BasketId: 1 } })

    assert.equal(res.status, 404)
    assert.equal(itemCountAfterCheckout, itemCount)
  })

  void it('POST placing an order for a basket with a negative total cost is possible', async () => {
    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: basketId, ProductId: 10, quantity: -100 })
    assert.equal(itemRes.status, 200)

    const res = await request(app).post(`/rest/basket/${basketId}/checkout`).set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('POST placing an order for a basket with 99% discount is possible', async () => {
    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: basketId, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)

    const couponRes = await request(app)
      .put(`/rest/basket/${basketId}/coupon/${encodeURIComponent(forgedCoupon)}`)
      .set(authHeader)
    assert.equal(couponRes.status, 200)
    assert.ok(couponRes.headers['content-type']?.includes('application/json'))
    assert.equal(couponRes.body.discount, 99)

    const res = await request(app).post(`/rest/basket/${basketId}/checkout`).set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('POST placing an order applies campaign discount and delivery method for deluxe user', async () => {
    const { token, bid } = await login(app, {
      email: 'ciso@' + config.get<string>('application.domain'),
      password: 'mDLx?94T~1CfVfZMzw@sJ9f?s3L6lbMqE70FfI8^54jbNikY5fymx7c!YbJb'
    })
    const deluxeAuthHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    const validOn = new Date('Mar 08, 2019 00:00:00 GMT+0100').getTime()
    const couponData = Buffer.from(`WMNSDY2019-${validOn}`).toString('base64')

    const res = await request(app)
      .post(`/rest/basket/${bid}/checkout`)
      .set(deluxeAuthHeader)
      .send({
        UserId: 16,
        couponData,
        orderDetails: {
          paymentId: 'card',
          addressId: 1,
          deliveryMethodId: 1
        }
      })

    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('POST placing an order charges the wallet when the balance is sufficient', async () => {
    const { token, bid } = await login(app, {
      email: 'jim@' + config.get<string>('application.domain'),
      password: 'ncc-1701'
    })
    const jimAuthHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    await WalletModel.update({ balance: 100 }, { where: { UserId: 2 } })
    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(jimAuthHeader)
      .send({ BasketId: bid, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)

    const res = await request(app)
      .post(`/rest/basket/${bid}/checkout`)
      .set(jimAuthHeader)
      .send({
        UserId: 2,
        orderDetails: {
          paymentId: 'wallet'
        }
      })

    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('POST placing an order returns an error when the wallet balance is insufficient', async () => {
    const { token } = await login(app, { email: 'admin@' + config.get<string>('application.domain'), password: 'admin123' })
    const adminAuthHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    const res = await request(app)
      .post('/rest/basket/1/checkout')
      .set(adminAuthHeader)
      .send({ UserId: 1, orderDetails: { paymentId: 'wallet' } })

    assert.equal(res.status, 500)
    assert.match(res.text, /Insufficient wallet balance/)
  })

  void describe('error cases', () => {
    void it('should return 500 if QuantityModel.findOne fails during checkout', async (t) => {
      const { token, bid } = await login(app, { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
      const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
      await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })

      t.mock.method(QuantityModel, 'findOne', () => { throw new Error('Quantity error') })
      const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
      assert.equal(res.status, 500)
      assert.match(res.text, /Quantity error/)
    })

    void it('should return 500 if WalletModel.findOne fails during checkout', async (t) => {
      const { token, bid } = await login(app, { email: 'admin@' + config.get<string>('application.domain'), password: 'admin123' })
      const adminAuthHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
      await request(app).post('/api/BasketItems').set(adminAuthHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })
      t.mock.method(WalletModel, 'findOne', () => { throw new Error('Wallet error') })

      const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(adminAuthHeader).send({ orderDetails: { paymentId: 'wallet' }, UserId: 1 })
      assert.equal(res.status, 500)
      assert.match(res.text, /Wallet error/)
    })

    void it('should return 500 if ordersCollection.insert fails during checkout', async (t) => {
      const { token, bid } = await login(app, { email: 'admin@' + config.get<string>('application.domain'), password: 'admin123' })
      const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
      await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })

      t.mock.method(db.ordersCollection, 'insert', async () => { throw new Error('Insert error') })
      const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
      assert.equal(res.status, 500)
      assert.match(res.text, /Insert error/)
    })

    void it('should return 500 if basket item cleanup fails after checkout', async (t) => {
      const { token, bid } = await login(app, { email: 'admin@' + config.get<string>('application.domain'), password: 'admin123' })
      const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
      await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })

      t.mock.method(BasketItemModel, 'destroy', () => { throw new Error('Destroy error') })
      const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)

      assert.equal(res.status, 500)
      assert.match(res.text, /Destroy error/)
    })

    void it('should return 500 if wallet bonus increment fails during checkout', async (t) => {
      const { token, bid } = await login(app, { email: 'admin@' + config.get<string>('application.domain'), password: 'admin123' })
      const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
      t.mock.method(WalletModel, 'increment', () => { throw new Error('Wallet increment error') })

      const res = await request(app)
        .post(`/rest/basket/${bid}/checkout`)
        .set(authHeader)
        .send({ UserId: 1, orderDetails: { paymentId: 'card' } })

      assert.equal(res.status, 500)
      assert.match(res.text, /Wallet increment error/)
    })
  })
})

void describe('/rest/basket/:id/coupon/:coupon', () => {
  void it('PUT apply valid coupon to existing basket', async () => {
    const res = await request(app)
      .put('/rest/basket/1/coupon/' + encodeURIComponent(validCoupon))
      .set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.discount, 15)
  })

  void it('PUT apply invalid coupon is not accepted', async () => {
    const res = await request(app)
      .put('/rest/basket/1/coupon/xxxxxxxxxx')
      .set(authHeader)
    assert.equal(res.status, 404)
  })

  void it('PUT apply outdated coupon is not accepted', async () => {
    const res = await request(app)
      .put('/rest/basket/1/coupon/' + encodeURIComponent(outdatedCoupon))
      .set(authHeader)
    assert.equal(res.status, 404)
  })

  void it('PUT apply valid coupon to non-existing basket throws error', async () => {
    const res = await request(app)
      .put('/rest/basket/4711/coupon/' + encodeURIComponent(validCoupon))
      .set(authHeader)
    assert.equal(res.status, 500)
  })
})
