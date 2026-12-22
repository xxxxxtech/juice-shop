/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import type pug from 'pug'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()
let compiledTemplate: Promise<pug.compileTemplate> | undefined

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function getCompiledTemplate () {
  if (!compiledTemplate) {
    compiledTemplate = (async () => {
      let template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
      const themeKey = config.get<string>('application.theme') as keyof typeof themes
      const theme = themes[themeKey] || themes['bluegrey-lightgreen']

      template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
      template = template.replace(/_favicon_/g, favicon())
      template = template.replace(/_bgColor_/g, theme.bgColor)
      template = template.replace(/_textColor_/g, theme.textColor)
      template = template.replace(/_navColor_/g, theme.navColor)
      template = template.replace(/_primLight_/g, theme.primLight)
      template = template.replace(/_primDark_/g, theme.primDark)
      template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

      const pugModule = (await import('pug')).default
      return pugModule.compile(template)
    })()
    void compiledTemplate.catch(() => { compiledTemplate = undefined })
  }
  return compiledTemplate
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let fn: pug.compileTemplate
    try {
      fn = await getCompiledTemplate()
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    try {
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return user.username && user.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && user.username.includes('<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn({
        username: user.username,
        email: user.email,
        role: user.role,
        profileImage: user.profileImage,
        emailHash: security.hash(user.email)
      }))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
