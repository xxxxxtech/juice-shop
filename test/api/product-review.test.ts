/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { challenges } from '../../data/datacache'
import * as db from '../../data/mongodb'
import * as security from '../../lib/insecurity'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/products/:id/reviews', () => {
  void it('GET product reviews by product id', async () => {
    const res = await request(app)
      .get('/rest/products/1/reviews')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    const review = res.body.data[0]
    assert.equal(typeof review.product, 'number')
    assert.equal(typeof review.message, 'string')
    assert.equal(typeof review.author, 'string')
  })

  void it('GET product reviews attack by injecting a mongoDB sleep command', async () => {
    const res = await request(app)
      .get('/rest/products/sleep(1)/reviews')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })

  // FIXME Turn on when #1960 is resolved
  void it.skip('GET product reviews by alphanumeric non-mongoDB-command product id', async () => {
    const res = await request(app)
      .get('/rest/products/kaboom/reviews')
    assert.equal(res.status, 400)
  })

  void it('PUT single product review can be created', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .send({
        message: 'Lorem Ipsum',
        author: 'Anonymous'
      })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })
})

void describe('/rest/products/reviews', () => {
  let reviewId: string

  before(async () => {
    const res = await request(app)
      .get('/rest/products/1/reviews')
    const response = res.body
    reviewId = response.data[0]._id
  })

  void it('PATCH single product review can be edited by its author', async () => {
    const email = 'bjoern.kimminich@gmail.com'
    const { token } = await login(app, {
      email,
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const originalMessage = 'Review created by its author'
    const updatedMessage = 'Review updated by its author'
    const createRes = await request(app)
      .put('/rest/products/1/reviews')
      .send({
        message: originalMessage,
        author: email
      })
    assert.equal(createRes.status, 201)

    const reviewsRes = await request(app)
      .get('/rest/products/1/reviews')
    const ownedReview = reviewsRes.body.data.find((review: { author: string, message: string }) => review.author === email && review.message === originalMessage)
    assert.ok(ownedReview)

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: ownedReview._id,
        message: updatedMessage
      })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.modified, 1)

    const updatedReviewsRes = await request(app)
      .get('/rest/products/1/reviews')
    const updatedReview = updatedReviewsRes.body.data.find((review: { _id: string }) => review._id === ownedReview._id)
    assert.equal(updatedReview.message, updatedMessage)
  })

  void it('PATCH single product review requires an authenticated user', async () => {
    const res = await request(app)
      .patch('/rest/products/reviews')
      .send({
        id: reviewId,
        message: 'Lorem Ipsum'
      })
    assert.equal(res.status, 401)
  })

  void it('PATCH single product review requires a user with an email', async () => {
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set({
        Authorization: `Bearer ${security.authorize()}`,
        'content-type': 'application/json'
      })
      .send({
        id: reviewId,
        message: 'Lorem Ipsum'
      })
    assert.equal(res.status, 401)
  })

  void it('PATCH single product review returns 500 when the update fails', async (t) => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    t.mock.method(db.reviewsCollection, 'update', async () => { throw new Error('Review update error') })

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: reviewId,
        message: 'Lorem Ipsum'
      })

    assert.equal(res.status, 500)
    assert.deepEqual(res.body, {})
  })

  void it('PATCH cannot edit another user’s review or solve the forged review challenge', async () => {
    const email = 'bjoern.kimminich@gmail.com'
    const { token } = await login(app, {
      email,
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const reviewsRes = await request(app)
      .get('/rest/products/1/reviews')
    const otherUsersReview = reviewsRes.body.data.find((review: { author: string }) => review.author !== email)
    assert.ok(otherUsersReview)
    challenges.forgedReviewChallenge.solved = false

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: otherUsersReview._id,
        message: 'Lorem Ipsum'
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.modified, 0)

    const unchangedReviewsRes = await request(app)
      .get('/rest/products/1/reviews')
    const unchangedReview = unchangedReviewsRes.body.data.find((review: { _id: string }) => review._id === otherUsersReview._id)
    assert.equal(unchangedReview.message, otherUsersReview.message)
    assert.equal(challenges.forgedReviewChallenge.solved, false)
  })

  void it('POST non-existing product review cannot be liked', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const res = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: 'does not exist'
      })
    assert.equal(res.status, 404)
  })

  void it('POST single product review can be liked', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const res = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: reviewId
      })
    assert.equal(res.status, 200)
  })

  void it('PATCH rejects an injected review selector and does not solve the NoSQL reviews challenge', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const injectedMessage = 'NoSQL review injection should be rejected'
    challenges.noSqlReviewsChallenge.solved = false

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: { $ne: -1 },
        message: injectedMessage
      })
    assert.equal(res.status, 400)

    const reviewsRes = await request(app)
      .get('/rest/products/1/reviews')
    assert.ok(reviewsRes.body.data.every((review: { message: string }) => review.message !== injectedMessage))
    assert.equal(challenges.noSqlReviewsChallenge.solved, false)
  })
})
