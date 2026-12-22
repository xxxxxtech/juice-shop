/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { ValidationError } from 'sequelize'
import { AddressModel } from '../models/address'

const addressFields = ['fullName', 'mobileNum', 'zipCode', 'streetAddress', 'city', 'state', 'country'] as const

export function getAddress () {
  return async (req: Request, res: Response) => {
    const addresses = await AddressModel.findAll({ where: { UserId: req.body.UserId } })
    res.status(200).json({ status: 'success', data: addresses })
  }
}

export function getAddressById () {
  return async (req: Request, res: Response) => {
    const address = await AddressModel.findOne({ where: { id: req.params.id, UserId: req.body.UserId } })
    if (address != null) {
      res.status(200).json({ status: 'success', data: address })
    } else {
      res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
    }
  }
}

export function updateAddressById () {
  return async (req: Request, res: Response) => {
    const where = { id: req.params.id, UserId: req.body.UserId }
    const attributes = Object.fromEntries(addressFields
      .filter((field) => req.body[field] !== undefined)
      .map((field) => [field, req.body[field]]))

    if (Object.keys(attributes).length === 0) {
      const address = await AddressModel.findOne({ where })
      if (address != null) {
        res.status(200).json({ status: 'success', data: address })
      } else {
        res.status(403).json({ status: 'error', data: 'Malicious activity detected.' })
      }
      return
    }

    try {
      const [count] = await AddressModel.update(attributes, { where, fields: [...addressFields], validate: true })
      if (count === 0) {
        res.status(403).json({ status: 'error', data: 'Malicious activity detected.' })
      } else {
        const address = await AddressModel.findOne({ where })
        res.status(200).json({ status: 'success', data: address })
      }
    } catch (error: unknown) {
      if (error instanceof ValidationError) {
        res.status(400).json({ status: 'error', message: error.message })
      } else {
        throw error
      }
    }
  }
}

export function delAddressById () {
  return async (req: Request, res: Response) => {
    const address = await AddressModel.destroy({ where: { id: req.params.id, UserId: req.body.UserId } })
    if (address) {
      res.status(200).json({ status: 'success', data: 'Address deleted successfully.' })
    } else {
      res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
    }
  }
}
